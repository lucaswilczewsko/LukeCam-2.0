/*
 * Motion detection on decoded 1/8-scale frames.
 *  - grayscale image vs. exponential moving background
 *  - per-zone (8x6) changed-pixel ratio, only enabled zones can trigger
 *  - global illumination change rejection (auto-exposure, lights switched)
 *  - trigger requires N consecutive positive analyses; ends after cooldown
 */
#include "lc_motion.h"
#include "lc_camera.h"
#include "lc_config.h"
#include <stdlib.h>
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "img_converters.h"
#include "jpeg_decoder.h"

static const char *TAG = "motion";

#define MAX_W 200
#define MAX_H 150

static lc_motion_cb_t s_cb;
static volatile bool s_active;
static volatile int s_level;
static uint8_t s_zone_lvl[LC_ZONE_ROWS * LC_ZONE_COLS];
static uint32_t s_triggers;
static volatile int s_noise;

bool lc_motion_active(void) { return s_active; }
int lc_motion_level(void) { return s_level; }

static void motion_task(void *arg)
{
    uint16_t *rgb = heap_caps_malloc(MAX_W * MAX_H * 2, MALLOC_CAP_SPIRAM);
    uint8_t *gray = heap_caps_malloc(MAX_W * MAX_H, MALLOC_CAP_SPIRAM);
    uint16_t *bg = heap_caps_malloc(MAX_W * MAX_H * 2, MALLOC_CAP_SPIRAM); /* 8.8 fixed point */
    if (!rgb || !gray || !bg) {
        ESP_LOGE(TAG, "out of memory");
        vTaskDelete(NULL);
        return;
    }
    int bw = 0, bh = 0;
    int warmup = 0;
    int hits = 0;
    int64_t last_motion_us = 0;
    uint32_t seq = 0;

    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(200)); /* ~5 analyses per second */
        if (!g_cfg.motion_en || g_cfg.privacy || !lc_camera_ready()) {
            if (s_active) { s_active = false; if (s_cb) s_cb(false, 0); }
            s_level = 0;
            warmup = 0;
            continue;
        }
        lc_frame_t *f = lc_frame_get(seq, 1000);
        if (!f) continue;
        seq = f->seq;
        int w = f->width / 8, h = f->height / 8;
        if (w > MAX_W || h > MAX_H || w < 8 || h < 6) { lc_frame_release(f); continue; }
        bool ok = jpg2rgb565_bounded(f->data, f->len, (uint8_t *)rgb, MAX_W * MAX_H * 2, JPEG_IMAGE_SCALE_1_8);
        lc_frame_release(f);
        if (!ok) continue;

        int n = w * h;
        for (int i = 0; i < n; i++) {
            uint16_t p = rgb[i];
            p = (p >> 8) | (p << 8); /* decoder emits big-endian RGB565 */
            int r = (p >> 11) << 3, g = ((p >> 5) & 0x3f) << 2, b = (p & 0x1f) << 3;
            gray[i] = (uint8_t)((r * 77 + g * 150 + b * 29) >> 8);
        }
        if (w != bw || h != bh || warmup == 0) {
            for (int i = 0; i < n; i++) bg[i] = gray[i] << 8;
            bw = w; bh = h;
            warmup = 1;
            continue;
        }
        if (warmup < 40) { /* ~8 s: let the background settle after start / setting changes (AE/AWB) */
            for (int i = 0; i < n; i++) bg[i] = (uint16_t)((bg[i] * 3 + (gray[i] << 8)) >> 2);
            warmup++;
            continue;
        }

        int sens = g_cfg.motion_sens;                    /* 1..100 */
        int pix_thr = 50 - (sens * 38) / 100;            /* 50..12 grey levels */
        int zone_pct_thr = 30 - (sens * 28) / 100;       /* 30%..2% of zone pixels */
        uint64_t zones = g_cfg.motion_zones;

        /* Noise floor: mean |frame - background|. In low light the sensor gain makes every pixel
         * jitter; raising the threshold above ~3x the noise floor rejects that grain while a real
         * object (large local change) still stands out. */
        uint32_t dsum = 0;
        for (int i = 0; i < n; i++) {
            int d = gray[i] - (bg[i] >> 8);
            dsum += d < 0 ? -d : d;
        }
        int noise = (int)(dsum / n);
        if (pix_thr < noise * 3 + 8) pix_thr = noise * 3 + 8;
        s_noise = noise;

        int changed_total = 0;
        int zc[LC_ZONE_ROWS * LC_ZONE_COLS] = {0}, zn[LC_ZONE_ROWS * LC_ZONE_COLS] = {0};
        for (int y = 0; y < h; y++) {
            int zr = y * LC_ZONE_ROWS / h;
            for (int x = 0; x < w; x++) {
                int i = y * w + x;
                int zi = zr * LC_ZONE_COLS + x * LC_ZONE_COLS / w;
                int d = gray[i] - (bg[i] >> 8);
                if (d < 0) d = -d;
                zn[zi]++;
                if (d > pix_thr) { zc[zi]++; changed_total++; }
            }
        }
        int global_pct = changed_total * 100 / n;
        int best = 0;
        bool trig = false;
        for (int z = 0; z < LC_ZONE_ROWS * LC_ZONE_COLS; z++) {
            int pct = zn[z] ? zc[z] * 100 / zn[z] : 0;
            s_zone_lvl[z] = pct;
            if (!((zones >> z) & 1)) continue;
            if (pct > best) best = pct;
            if (pct >= zone_pct_thr) trig = true;
        }
        /* Large global change = lighting change; re-learn quickly instead of triggering. */
        bool lighting = global_pct > 65;
        int alpha_shift = lighting ? 1 : (trig ? 5 : 3);
        for (int i = 0; i < n; i++) {
            int b = bg[i];
            b += (((int)gray[i] << 8) - b) >> alpha_shift;
            bg[i] = (uint16_t)b;
        }
        s_level = best > 100 ? 100 : best;
        if (lighting) trig = false;

        int64_t now = esp_timer_get_time();
        if (trig) hits++; else hits = 0;
        if (hits >= 3) {
            last_motion_us = now;
            if (!s_active) {
                s_active = true;
                s_triggers++;
                ESP_LOGI(TAG, "motion START (level %d%%)", s_level);
                if (s_cb) s_cb(true, s_level);
            }
        }
        if (s_active && now - last_motion_us > (int64_t)g_cfg.motion_cooldown_s * 1000000) {
            s_active = false;
            ESP_LOGI(TAG, "motion END");
            if (s_cb) s_cb(false, 0);
        }
    }
}

esp_err_t lc_motion_init(lc_motion_cb_t cb)
{
    s_cb = cb;
    LC_TASK_PSRAM(motion_task, "motion", 6144, NULL, 4, 1);
    return ESP_OK;
}

cJSON *lc_motion_status_json(void)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "active", s_active);
    cJSON_AddNumberToObject(o, "level", s_level);
    cJSON_AddNumberToObject(o, "triggers", s_triggers);
    cJSON_AddNumberToObject(o, "noise", s_noise);
    cJSON *z = cJSON_AddArrayToObject(o, "zones");
    for (int i = 0; i < LC_ZONE_ROWS * LC_ZONE_COLS; i++) cJSON_AddItemToArray(z, cJSON_CreateNumber(s_zone_lvl[i]));
    return o;
}
