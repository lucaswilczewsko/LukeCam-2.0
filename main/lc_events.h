#pragma once
#include "lc_common.h"
#include "cJSON.h"

typedef enum { LC_EVT_MOTION = 0, LC_EVT_MOTION_END, LC_EVT_SNAPSHOT, LC_EVT_SYSTEM } lc_evt_type_t;

esp_err_t lc_events_init(void);
/* Queue an event. For LC_EVT_MOTION a snapshot of the current frame is stored if enabled. */
void lc_events_post(lc_evt_type_t type, int level, const char *text);
/* Events for a given day (from SD), or recent RAM events if day == NULL. Newest first. */
cJSON *lc_events_json(const char *day, int limit);
/* Sends a test webhook; returns HTTP status or negative error. */
int lc_webhook_test(void);
