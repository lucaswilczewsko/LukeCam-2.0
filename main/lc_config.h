#pragma once
#include "lc_common.h"
#include "cJSON.h"

typedef enum { LC_REC_OFF = 0, LC_REC_CONTINUOUS = 1, LC_REC_MOTION = 2 } lc_rec_mode_t;

typedef struct {
    /* device */
    char name[33];
    char hostname[33];
    char tz[49];
    char ntp[65];
    /* wifi station */
    char sta_ssid[33];
    char sta_pass[65];
    /* camera */
    int framesize;        /* framesize_t, limited to QVGA..UXGA */
    int quality;          /* 6..40 (lower = better) */
    int brightness, contrast, saturation; /* -2..2 */
    int wb_mode;          /* 0 auto,1 sunny,2 cloudy,3 office,4 home */
    bool hmirror, vflip;
    int ae_level;         /* exposure compensation -2..2 */
    int gainceiling;      /* 0..6 = 2x..128x max sensor gain */
    int special_effect;   /* 0 none,1 negative,2 grayscale,3 red,4 green,5 blue,6 sepia */
    bool night_mode;      /* DSP auto-exposure (aec2): better in low light */
    int stream_fps;       /* 1..30 cap for live view */
    /* recording */
    int rec_mode;         /* lc_rec_mode_t */
    int rec_fps;          /* 1..20 */
    int segment_min;      /* 1..30 */
    int prerec_s;         /* 0..10 */
    int postrec_s;        /* 5..120 */
    bool loop_overwrite;
    int min_free_mb;      /* keep at least this much free */
    bool sched_en;
    uint32_t sched[7];    /* bit h set = hour h active, [0]=Sunday */
    /* motion */
    bool motion_en;
    int motion_sens;      /* 1..100 */
    uint64_t motion_zones;/* 8x6 grid, bit (row*8+col) set = active */
    bool motion_snapshot;
    int motion_cooldown_s;/* 5..300 */
    /* privacy */
    bool privacy;
    bool status_led;      /* on-board RGB LED lit */
    /* notifications */
    bool webhook_en;
    char webhook_url[161];
    char webhook_secret[65];
    /* security */
    int session_idle_min; /* 5..240 */
} lc_config_t;

extern lc_config_t g_cfg;

void lc_config_init(void);
void lc_config_lock(void);
void lc_config_unlock(void);
esp_err_t lc_config_save(void);
/* Applies validated fields from JSON. On error returns ESP_ERR_INVALID_ARG and fills err. */
esp_err_t lc_config_apply_json(const cJSON *j, char *err, size_t errlen);
/* Serialises non-secret config. */
cJSON *lc_config_to_json(bool include_secrets);
/* NVS helpers for small secret blobs. */
esp_err_t lc_nvs_get_str(const char *key, char *out, size_t len);
esp_err_t lc_nvs_set_str(const char *key, const char *val);
esp_err_t lc_nvs_get_blob(const char *key, void *out, size_t *len);
esp_err_t lc_nvs_set_blob(const char *key, const void *val, size_t len);
esp_err_t lc_nvs_erase_all(void);
