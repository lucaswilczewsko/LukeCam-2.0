/*
 * On-board WS2812 RGB LED, driven with the RMT peripheral (no extra component).
 * Setting "status_led": on = dim steady green, off (default) = dark. The LED is always
 * written once at boot because a WS2812 can latch a random colour at power-up.
 * A board's hard-wired red power LED cannot be controlled by firmware.
 */
#include "lc_led.h"
#include "lc_board.h"
#include "lc_config.h"
#include "driver/rmt_tx.h"

static const char *TAG = "led";
static rmt_channel_handle_t s_chan;
static rmt_encoder_handle_t s_enc;
static SemaphoreHandle_t s_lock;

#define RES_HZ 10000000 /* 0.1 us per tick */

static void led_write(uint8_t r, uint8_t g, uint8_t b)
{
    if (!s_chan) return;
    const uint8_t grb[3] = {g, r, b};
    rmt_symbol_word_t sym[24 + 1];
    int n = 0;
    for (int i = 0; i < 3; i++)
        for (int bit = 7; bit >= 0; bit--) {
            bool one = (grb[i] >> bit) & 1;
            sym[n++] = (rmt_symbol_word_t){.level0 = 1, .duration0 = one ? 9 : 3, .level1 = 0, .duration1 = one ? 3 : 9};
        }
    sym[n++] = (rmt_symbol_word_t){.level0 = 0, .duration0 = 400, .level1 = 0, .duration1 = 400}; /* 80 us latch */
    rmt_transmit_config_t tx = {.loop_count = 0};
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (rmt_transmit(s_chan, s_enc, sym, sizeof(sym), &tx) == ESP_OK) rmt_tx_wait_all_done(s_chan, 100);
    xSemaphoreGive(s_lock);
}

void lc_led_apply(void)
{
    if (g_cfg.status_led) led_write(0, 8, 0);
    else led_write(0, 0, 0);
}

void lc_led_init(void)
{
#if LC_STATUS_LED_GPIO >= 0
    s_lock = xSemaphoreCreateMutex();
    rmt_tx_channel_config_t cc = {
        .gpio_num = LC_STATUS_LED_GPIO,
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = RES_HZ,
        .mem_block_symbols = 48,
        .trans_queue_depth = 2,
    };
    rmt_copy_encoder_config_t ec = {};
    if (rmt_new_tx_channel(&cc, &s_chan) != ESP_OK || rmt_new_copy_encoder(&ec, &s_enc) != ESP_OK ||
        rmt_enable(s_chan) != ESP_OK) {
        ESP_LOGW(TAG, "RGB LED unavailable on GPIO%d", LC_STATUS_LED_GPIO);
        s_chan = NULL;
        return;
    }
    lc_led_apply();
    ESP_LOGI(TAG, "status LED %s", g_cfg.status_led ? "on" : "off");
#endif
}
