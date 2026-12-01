#include "lc_camera.h"
#include "lc_board.h"
#include "lc_config.h"
#include "lc_audit.h"
#include <stdlib.h>
#include "esp_camera.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"

static const char *TAG = "camera";

static bool s_ready;
static lc_frame_t *s_latest;
static uint32_t s_seq;
static SemaphoreHandle_t s_mx;
static float s_fps;
static char s_sensor[16] = "none";
static volatile bool s_reapply;
static uint32_t s_errors;

lc_frame_t *lc_frame_ref(lc_frame_t *f)
{
    if (!f) return NULL;
    xSemaphoreTake(s_mx, portMAX_DELAY);
    f->refs++;
    xSemaphoreGive(s_mx);
    return f;
}

void lc_frame_release(lc_frame_t *f)
{
    if (!f) return;
    bool free_it;
    xSemaphoreTake(s_mx, portMAX_DELAY);
    free_it = (--f->refs == 0);
    xSemaphoreGive(s_mx);
    if (free_it) {
        heap_caps_free(f->data);
        heap_caps_free(f);
    }
}

lc_frame_t *lc_frame_get(uint32_t after_seq, int timeout_ms)
{
    int64_t until = esp_timer_get_time() + (int64_t)timeout_ms * 1000;
    for (;;) {
        lc_frame_t *f = NULL;
        xSemaphoreTake(s_mx, portMAX_DELAY);
        if (s_latest && s_latest->seq != after_seq) {
            f = s_latest;
            f->refs++;
        }
        xSemaphoreGive(s_mx);
        if (f) return f;
        if (esp_timer_get_time() >= until) return NULL;
        vTaskDelay(pdMS_TO_TICKS(8));
    }
}

static void publish(camera_fb_t *fb)
{
    lc_frame_t *f = heap_caps_calloc(1, sizeof(lc_frame_t), MALLOC_CAP_SPIRAM);
    if (!f) return;
    f->data = heap_caps_malloc(fb->len, MALLOC_CAP_SPIRAM);
    if (!f->data) { heap_caps_free(f); return; }
    memcpy(f->data, fb->buf, fb->len);
    f->len = fb->len;
    f->width = fb->width;
    f->height = fb->height;
    f->ts_us = esp_timer_get_time();
    f->wall = time(NULL);
    f->refs = 1; /* hub reference */
    lc_frame_t *old;
    xSemaphoreTake(s_mx, portMAX_DELAY);
    f->seq = ++s_seq;
    old = s_latest;
    s_latest = f;
    xSemaphoreGive(s_mx);
    lc_frame_release(old);
}

static void drop_latest(void)
{
    lc_frame_t *old;
    xSemaphoreTake(s_mx, portMAX_DELAY);
    old = s_latest;
    s_latest = NULL;
    xSemaphoreGive(s_mx);
    lc_frame_release(old);
}

static void apply_sensor(void)
{
    sensor_t *s = esp_camera_sensor_get();
    if (!s) return;
    lc_config_lock();
    lc_config_t c = g_cfg;
    lc_config_unlock();
    s->set_framesize(s, (framesize_t)c.framesize);
    s->set_quality(s, c.quality);
    s->set_brightness(s, c.brightness);
    s->set_contrast(s, c.contrast);
    s->set_saturation(s, c.saturation);
    s->set_hmirror(s, c.hmirror);
    s->set_vflip(s, c.vflip);
    if (c.wb_mode == 0) { s->set_whitebal(s, 1); s->set_awb_gain(s, 1); s->set_wb_mode(s, 0); }
    else { s->set_whitebal(s, 1); s->set_awb_gain(s, 1); s->set_wb_mode(s, c.wb_mode); }
    s->set_ae_level(s, c.ae_level);
    s->set_gainceiling(s, (gainceiling_t)c.gainceiling);
    s->set_special_effect(s, c.special_effect);
    s->set_aec2(s, c.night_mode);
    s->set_gain_ctrl(s, 1);
    s->set_exposure_ctrl(s, 1);
    s->set_lenc(s, 1);
    s->set_bpc(s, 1);
    s->set_wpc(s, 1);
    s->set_dcw(s, 1);
}

static void capture_task(void *arg)
{
    int64_t win_start = esp_timer_get_time();
    int win_frames = 0;
    for (;;) {
        if (g_cfg.privacy) {
            drop_latest();
            s_fps = 0;
            vTaskDelay(pdMS_TO_TICKS(250));
            continue;
        }
        if (s_reapply) {
            s_reapply = false;
            apply_sensor();
            /* discard frames captured with old settings */
            for (int i = 0; i < 2; i++) { camera_fb_t *fb = esp_camera_fb_get(); if (fb) esp_camera_fb_return(fb); }
        }
        camera_fb_t *fb = esp_camera_fb_get();
        if (!fb) {
            if ((++s_errors % 20) == 1) ESP_LOGW(TAG, "frame capture failed (%lu)", (unsigned long)s_errors);
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }
        /* sanity check JPEG markers */
        if (fb->len > 4 && fb->buf[0] == 0xFF && fb->buf[1] == 0xD8) publish(fb);
        esp_camera_fb_return(fb);
        win_frames++;
        int64_t now = esp_timer_get_time();
        if (now - win_start >= 2000000) {
            s_fps = win_frames * 1000000.0f / (now - win_start);
            win_frames = 0;
            win_start = now;
        }
    }
}

esp_err_t lc_camera_init(void)
{
    s_mx = xSemaphoreCreateMutex();
    camera_config_t c = {
        .pin_pwdn = LC_CAM_PIN_PWDN, .pin_reset = LC_CAM_PIN_RESET, .pin_xclk = LC_CAM_PIN_XCLK,
        .pin_sccb_sda = LC_CAM_PIN_SIOD, .pin_sccb_scl = LC_CAM_PIN_SIOC,
        .pin_d7 = LC_CAM_PIN_D7, .pin_d6 = LC_CAM_PIN_D6, .pin_d5 = LC_CAM_PIN_D5, .pin_d4 = LC_CAM_PIN_D4,
        .pin_d3 = LC_CAM_PIN_D3, .pin_d2 = LC_CAM_PIN_D2, .pin_d1 = LC_CAM_PIN_D1, .pin_d0 = LC_CAM_PIN_D0,
        .pin_vsync = LC_CAM_PIN_VSYNC, .pin_href = LC_CAM_PIN_HREF, .pin_pclk = LC_CAM_PIN_PCLK,
        .xclk_freq_hz = 20000000,
        .ledc_timer = LEDC_TIMER_0, .ledc_channel = LEDC_CHANNEL_0,
        .pixel_format = PIXFORMAT_JPEG,
        .frame_size = FRAMESIZE_UXGA,     /* allocate for the largest selectable size */
        .jpeg_quality = 10,
        .fb_count = 2,
        .fb_location = CAMERA_FB_IN_PSRAM,
        .grab_mode = CAMERA_GRAB_LATEST,
        .sccb_i2c_port = 1,
    };
    esp_err_t e = esp_camera_init(&c);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "camera init failed: %s (check ribbon cable / pin map in lc_board.h)", esp_err_to_name(e));
        lc_audit(LC_AUD_WARN, NULL, NULL, "camera init failed: %s", esp_err_to_name(e));
        return e;
    }
    sensor_t *s = esp_camera_sensor_get();
    camera_sensor_info_t *info = s ? esp_camera_sensor_get_info(&s->id) : NULL;
    if (info) strlcpy(s_sensor, info->name, sizeof(s_sensor));
    ESP_LOGI(TAG, "sensor %s (PID 0x%04x)", s_sensor, s ? s->id.PID : 0);
    apply_sensor();
    s_ready = true;
    xTaskCreatePinnedToCore(capture_task, "cam_cap", 4096, NULL, 6, NULL, 1);
    return ESP_OK;
}

bool lc_camera_ready(void) { return s_ready; }
float lc_camera_fps(void) { return s_fps; }

esp_err_t lc_camera_apply_settings(void)
{
    if (!s_ready) return ESP_ERR_INVALID_STATE;
    s_reapply = true;
    return ESP_OK;
}

cJSON *lc_camera_status_json(void)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "ready", s_ready);
    cJSON_AddStringToObject(o, "sensor", s_sensor);
    cJSON_AddNumberToObject(o, "fps", (int)(s_fps * 10) / 10.0);
    cJSON_AddNumberToObject(o, "errors", s_errors);
    lc_frame_t *f = s_ready ? lc_frame_get(0, 0) : NULL;
    if (f) {
        cJSON_AddNumberToObject(o, "width", f->width);
        cJSON_AddNumberToObject(o, "height", f->height);
        cJSON_AddNumberToObject(o, "frame_bytes", f->len);
        lc_frame_release(f);
    }
    return o;
}
