#pragma once
#include "lc_common.h"
#include "cJSON.h"

esp_err_t lc_recorder_init(void);
void lc_recorder_motion(bool active);
/* Manual recording (auto-stops after 30 minutes). */
void lc_recorder_manual(bool on);
/* Suspend writes (e.g. while formatting). Blocks until the current file is closed. */
void lc_recorder_suspend(bool suspend);
bool lc_recorder_active(void);
cJSON *lc_recorder_status_json(void);
/* JSON list of recordings for day. */
cJSON *lc_recorder_list(const char *day);
/* Validates a recording file name like 142233_300_M.avi */
bool lc_recorder_valid_name(const char *f);
