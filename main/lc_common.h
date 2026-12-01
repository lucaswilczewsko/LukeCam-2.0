#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "esp_err.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "freertos/idf_additions.h"

/* Task whose stack lives in PSRAM. Only for tasks that never write to flash (NVS/OTA). */
#define LC_TASK_PSRAM(fn, name, stack, arg, prio, core) \
    xTaskCreatePinnedToCoreWithCaps(fn, name, stack, arg, prio, NULL, core, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)

#define LC_PRODUCT        "LukeCam"
#define LC_SD_MOUNT       "/sdcard"
#define LC_DIR_REC        LC_SD_MOUNT "/rec"
#define LC_DIR_EVT        LC_SD_MOUNT "/events"
#define LC_DIR_SNAP       LC_SD_MOUNT "/snap"
#define LC_DIR_SYS        LC_SD_MOUNT "/system"

#define LC_ARRAY_SIZE(a)  (sizeof(a) / sizeof((a)[0]))

/* True once wall-clock time is trustworthy (SNTP or browser sync). */
bool lc_time_valid(void);
void lc_time_set_valid(void);
/* "YYYYMMDD" and "HHMMSS" for now (local time). */
void lc_time_day_str(char out[9]);
void lc_time_hms_str(char out[7]);

/* Constant-time memory compare. Returns true when equal. */
bool lc_ct_equal(const void *a, const void *b, size_t len);
/* Fill with hardware RNG and render as lowercase hex (out needs 2*n+1). */
void lc_random_hex(char *out, size_t nbytes);
void lc_hex(const uint8_t *in, size_t n, char *out);

/* Validates "YYYYMMDD". */
bool lc_valid_day(const char *s);
/* Validates a plain file name: [A-Za-z0-9_.-], 1..48 chars, no "..", no leading dot. */
bool lc_valid_fname(const char *s);
