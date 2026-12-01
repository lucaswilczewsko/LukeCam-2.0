#pragma once
#include "lc_common.h"
#include "cJSON.h"

esp_err_t lc_storage_init(void);
bool lc_storage_ready(void);
/* Periodic: remount attempts, free-space enforcement. */
void lc_storage_tick(void);
uint64_t lc_storage_free_bytes(void);
uint64_t lc_storage_total_bytes(void);
cJSON *lc_storage_status_json(void);
esp_err_t lc_storage_format(void);
/* Deletes oldest recordings until free space >= min_free. Returns bytes freed. */
uint64_t lc_storage_make_room(uint64_t min_free);
/* Mark an I/O error; triggers remount check. */
void lc_storage_io_error(void);
esp_err_t lc_mkdir_p(const char *path);
/* JSON array of day directories (YYYYMMDD) under base, newest first. */
cJSON *lc_storage_list_days(const char *base);
