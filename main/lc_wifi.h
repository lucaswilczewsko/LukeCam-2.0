#pragma once
#include "lc_common.h"
#include "cJSON.h"

esp_err_t lc_wifi_init(void);
/* Saves credentials and (re)connects. */
esp_err_t lc_wifi_connect(const char *ssid, const char *pass);
cJSON *lc_wifi_scan_json(void);
cJSON *lc_wifi_status_json(void);
bool lc_wifi_sta_connected(void);
const char *lc_wifi_ap_ssid(void);
const char *lc_wifi_ap_pass(void);
/* Called when setup completes / hostname changes. */
void lc_wifi_update_ap_policy(void);
void lc_wifi_apply_hostname(void);
void lc_wifi_restart_sntp(void);
