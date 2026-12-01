#pragma once
#include "lc_common.h"
#include "cJSON.h"

/* Reference counted JPEG frame shared between live view, recorder and motion detector. */
typedef struct {
    uint8_t *data;
    size_t len;
    uint16_t width, height;
    uint32_t seq;
    int64_t ts_us;     /* esp_timer time */
    time_t wall;       /* wall clock at capture */
    int refs;
} lc_frame_t;

esp_err_t lc_camera_init(void);
bool lc_camera_ready(void);
/* Returns a referenced frame newer than after_seq, waiting up to timeout_ms. NULL on timeout. */
lc_frame_t *lc_frame_get(uint32_t after_seq, int timeout_ms);
lc_frame_t *lc_frame_ref(lc_frame_t *f);
void lc_frame_release(lc_frame_t *f);
/* Re-apply image settings from g_cfg (resolution, quality, flips, ...). */
esp_err_t lc_camera_apply_settings(void);
cJSON *lc_camera_status_json(void);
float lc_camera_fps(void);
