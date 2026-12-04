/*
 * LukeCam 2.0 - ESP32-S3 security camera firmware.
 * Boot sequence, self-test / rollback confirmation, factory reset button, health monitor.
 */
#include "lc_common.h"
#include "lc_board.h"
#include "lc_config.h"
#include "lc_audit.h"
#include "lc_auth.h"
#include "lc_tls.h"
#include "lc_wifi.h"
#include "lc_camera.h"
#include "lc_storage.h"
#include "lc_motion.h"
#include "lc_recorder.h"
#include "lc_events.h"
#include "lc_http.h"
#include "lc_ota.h"
#include "lc_led.h"
#include "nvs_flash.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_app_desc.h"
#include "esp_heap_caps.h"
#include "driver/gpio.h"
#include "driver/uart.h"
#include <stdio.h>
#include "cJSON.h"

static const char *TAG = "lukecam";

static void on_motion(bool started, int level)
{
    lc_recorder_motion(started);
    if (started) lc_events_post(LC_EVT_MOTION, level, "motion detected");
    else lc_events_post(LC_EVT_MOTION_END, 0, NULL);
}

static void factory_reset_task(void *arg)
{
    vTaskDelay(pdMS_TO_TICKS(1500));
    lc_recorder_suspend(true);
    /* keep the per-device setup AP password (it is the "label" secret) */
    char ap[24] = "";
    lc_nvs_get_str("ap_pass", ap, sizeof(ap));
    lc_nvs_erase_all();
    if (ap[0]) lc_nvs_set_str("ap_pass", ap);
    ESP_LOGW(TAG, "factory reset complete, restarting");
    esp_restart();
}

void lc_factory_reset_now(void)
{
    lc_auth_factory_reset();
    xTaskCreate(factory_reset_task, "freset", 3072, NULL, 10, NULL);
}

static void button_task(void *arg)
{
    gpio_config_t io = {.pin_bit_mask = 1ULL << LC_BTN_RESET_GPIO, .mode = GPIO_MODE_INPUT, .pull_up_en = 1};
    gpio_config(&io);
    int held = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(100));
        if (gpio_get_level(LC_BTN_RESET_GPIO) == 0) {
            held++;
            if (held == 30) ESP_LOGW(TAG, "keep holding BOOT for factory reset...");
            if (held == 100) {
                lc_audit(LC_AUD_SEC, NULL, "button", "FACTORY RESET via button");
                lc_audit_flush();
                lc_factory_reset_now();
            }
        } else {
            held = 0;
        }
    }
}

/* ---- Serial service console (physical access). Wi-Fi changes only in setup mode. ---- */
static int parse_args(char *line, char **argv, int max)
{
    int n = 0;
    char *p = line;
    while (*p && n < max) {
        while (*p == ' ') p++;
        if (!*p) break;
        if (*p == '"') {
            argv[n++] = ++p;
            while (*p && *p != '"') p++;
        } else {
            argv[n++] = p;
            while (*p && *p != ' ') p++;
        }
        if (*p) *p++ = 0;
    }
    return n;
}

static void console_task(void *arg)
{
    uart_driver_install(UART_NUM_0, 512, 0, 0, NULL, 0);
    char line[160];
    size_t len = 0;
    for (;;) {
        uint8_t c;
        if (uart_read_bytes(UART_NUM_0, &c, 1, portMAX_DELAY) != 1) continue;
        if (c == '\r' || c == '\n') {
            if (!len) continue;
            line[len] = 0;
            len = 0;
            char *argv[4];
            int argc = parse_args(line, argv, 4);
            if (argc == 0) continue;
            if (!strcmp(argv[0], "status")) {
                cJSON *w = lc_wifi_status_json();
                char *t = cJSON_PrintUnformatted(w);
                printf("\nwifi: %s\nsetup_mode: %s\ncert: %s\n", t, lc_auth_has_users() ? "no" : "yes", lc_tls_fingerprint());
                cJSON_free(t);
                cJSON_Delete(w);
            } else if (!strcmp(argv[0], "wifi") && argc >= 2) {
                if (lc_auth_has_users()) printf("\nrefused: device already set up - use the web portal\n");
                else {
                    lc_wifi_connect(argv[1], argc >= 3 ? argv[2] : "");
                    printf("\nconnecting to \"%s\"...\n", argv[1]);
                }
            } else {
                printf("\ncommands: status | wifi \"<ssid>\" \"<password>\" (setup mode only)\n");
            }
            memset(line, 0, sizeof(line));
        } else if (len < sizeof(line) - 1 && c >= 0x20) {
            line[len++] = (char)c;
        }
    }
}

static void health_task(void *arg)
{
    int ticks = 0;
    bool validated = false;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(5000));
        ticks++;
        lc_storage_tick();
        lc_audit_flush();
        /* Rollback protection: confirm new firmware only after 30 s of healthy operation. */
        if (!validated && ticks >= 6) {
            validated = true;
            lc_ota_mark_valid();
        }
        if (ticks % 12 == 0) {
            ESP_LOGI(TAG, "health: heap int %u KB (min %u KB), psram %u KB, cam %.1f fps, sd %s",
                     (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) >> 10),
                     (unsigned)(heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL) >> 10),
                     (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) >> 10), lc_camera_fps(),
                     lc_storage_ready() ? "ok" : "absent");
        }
    }
}

void app_main(void)
{
    const esp_app_desc_t *d = esp_app_get_description();
    ESP_LOGI(TAG, "==== %s firmware %s (%s %s) ====", LC_PRODUCT, d->version, d->date, d->time);

    esp_err_t e = nvs_flash_init();
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        e = nvs_flash_init();
    }
    ESP_ERROR_CHECK(e);

    esp_log_level_set("JPEG", ESP_LOG_NONE);   /* frames corrupted during flash writes are expected and discarded */
    lc_config_init();
    lc_led_init();
    lc_audit_init();
    lc_audit(LC_AUD_INFO, NULL, NULL, "boot: firmware %s, reset reason %d", d->version, esp_reset_reason());
    lc_auth_init();
    ESP_ERROR_CHECK(lc_wifi_init());     /* RF on: hardware RNG now has full entropy */
    ESP_ERROR_CHECK(lc_tls_init());
    lc_storage_init();
    lc_camera_init();
    lc_events_init();
    lc_motion_init(on_motion);
    lc_recorder_init();
    ESP_ERROR_CHECK(lc_http_start());
    LC_TASK_PSRAM(button_task, "button", 3072, NULL, 2, tskNO_AFFINITY);
    xTaskCreate(health_task, "health", 4096, NULL, 2, NULL);
    xTaskCreate(console_task, "console", 4096, NULL, 2, NULL);

    if (!lc_auth_has_users()) {
        ESP_LOGW(TAG, "================ FIRST-TIME SETUP ================");
        ESP_LOGW(TAG, " 1. Join Wi-Fi  \"%s\"  password: %s", lc_wifi_ap_ssid(), lc_wifi_ap_pass());
        ESP_LOGW(TAG, " 2. Open        https://192.168.4.1");
        ESP_LOGW(TAG, " 3. Verify cert fingerprint %.23s...", lc_tls_fingerprint());
        ESP_LOGW(TAG, "==================================================");
    }
}
