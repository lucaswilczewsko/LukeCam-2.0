#pragma once
#include "lc_common.h"
#include "cJSON.h"

#define LC_ZONE_COLS 8
#define LC_ZONE_ROWS 6

typedef void (*lc_motion_cb_t)(bool started, int level);

esp_err_t lc_motion_init(lc_motion_cb_t cb);
bool lc_motion_active(void);
int lc_motion_level(void);  /* 0..100 activity of the most active enabled zone */
cJSON *lc_motion_status_json(void);
