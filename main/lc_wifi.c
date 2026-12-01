#include "lc_wifi.h"
#include "lc_config.h"
#include "lc_audit.h"
#include "lc_auth.h"
#include <stdio.h>
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_netif_sntp.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "mdns.h"
#include "lwip/ip4_addr.h"

static const char *TAG = "wifi";

static esp_netif_t *s_sta, *s_ap;
static char s_ap_ssid[33], s_ap_pass[20];
static volatile bool s_connected;
static volatile bool s_ap_on;
static int64_t s_last_conn_change;
static esp_timer_handle_t s_retry_timer;
static int s_retry;
static bool s_sntp_started;
static SemaphoreHandle_t s_scan_mx;

static void gen_ap_pass(char *out, size_t n)
{
    static const char alpha[] = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    for (size_t i = 0; i < n; i++) {
        uint32_t r;
        do { r = esp_random() & 0x3f; } while (r >= sizeof(alpha) - 1);
        out[i] = alpha[r];
    }
    out[n] = 0;
}

static void sntp_sync_cb(struct timeval *tv)
{
    (void)tv;
    if (!lc_time_valid()) lc_audit(LC_AUD_INFO, NULL, NULL, "time synchronised via NTP");
    lc_time_set_valid();
}

void lc_wifi_restart_sntp(void)
{
    if (s_sntp_started) {
        esp_netif_sntp_deinit();
        s_sntp_started = false;
    }
    if (!s_connected) return;
    esp_sntp_config_t c = ESP_NETIF_SNTP_DEFAULT_CONFIG(g_cfg.ntp);
    c.sync_cb = sntp_sync_cb;
    c.start = true;
    if (esp_netif_sntp_init(&c) == ESP_OK) s_sntp_started = true;
}

static void set_ap(bool on)
{
    if (on == s_ap_on) return;
    wifi_mode_t mode = on ? WIFI_MODE_APSTA : WIFI_MODE_STA;
    esp_wifi_set_mode(mode);
    if (on) {
        wifi_config_t ap = {0};
        strlcpy((char *)ap.ap.ssid, s_ap_ssid, sizeof(ap.ap.ssid));
        ap.ap.ssid_len = strlen(s_ap_ssid);
        strlcpy((char *)ap.ap.password, s_ap_pass, sizeof(ap.ap.password));
        ap.ap.authmode = WIFI_AUTH_WPA2_WPA3_PSK;
        ap.ap.pmf_cfg.capable = true;
        ap.ap.max_connection = 3;
        ap.ap.channel = 6;
        esp_wifi_set_config(WIFI_IF_AP, &ap);
        ESP_LOGW(TAG, "Setup AP ON  SSID=\"%s\"  password=\"%s\"  https://192.168.4.1", s_ap_ssid, s_ap_pass);
    } else {
        ESP_LOGI(TAG, "Setup AP OFF");
    }
    s_ap_on = on;
}

void lc_wifi_update_ap_policy(void)
{
    bool need_ap = !g_cfg.sta_ssid[0] || !lc_auth_has_users();
    int64_t now = esp_timer_get_time();
    if (!need_ap && g_cfg.sta_ssid[0]) {
        /* Fallback: AP after 2 min without station link; off 30 s after reconnect. */
        if (!s_connected && now - s_last_conn_change > 120LL * 1000000) need_ap = true;
        else if (s_connected && s_ap_on && now - s_last_conn_change < 30LL * 1000000) need_ap = true;
    }
    set_ap(need_ap);
}

static void retry_cb(void *arg)
{
    (void)arg;
    if (g_cfg.sta_ssid[0] && !s_connected) esp_wifi_connect();
}

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        if (g_cfg.sta_ssid[0]) esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *d = data;
        if (s_connected) {
            lc_audit(LC_AUD_WARN, NULL, NULL, "Wi-Fi disconnected (reason %d)", d->reason);
            s_last_conn_change = esp_timer_get_time();
        }
        s_connected = false;
        int delay_s = s_retry < 5 ? 2 : s_retry < 15 ? 10 : 30;
        s_retry++;
        esp_timer_stop(s_retry_timer);
        esp_timer_start_once(s_retry_timer, (uint64_t)delay_s * 1000000);
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = data;
        s_connected = true;
        s_retry = 0;
        s_last_conn_change = esp_timer_get_time();
        ESP_LOGI(TAG, "connected, IP " IPSTR "  ->  https://" IPSTR "  or  https://%s.local", IP2STR(&e->ip_info.ip),
                 IP2STR(&e->ip_info.ip), g_cfg.hostname);
        lc_audit(LC_AUD_INFO, NULL, NULL, "Wi-Fi connected to %s, IP " IPSTR, g_cfg.sta_ssid, IP2STR(&e->ip_info.ip));
        lc_wifi_restart_sntp();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STACONNECTED) {
        wifi_event_ap_staconnected_t *e = data;
        lc_audit(LC_AUD_INFO, NULL, NULL, "client " MACSTR " joined setup AP", MAC2STR(e->mac));
    }
}

void lc_wifi_apply_hostname(void)
{
    esp_netif_set_hostname(s_sta, g_cfg.hostname);
    mdns_hostname_set(g_cfg.hostname);
    mdns_instance_name_set(g_cfg.name);
}

static void policy_task(void *arg)
{
    for (;;) {
        lc_wifi_update_ap_policy();
        vTaskDelay(pdMS_TO_TICKS(5000));
    }
}

esp_err_t lc_wifi_init(void)
{
    s_scan_mx = xSemaphoreCreateMutex();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    s_sta = esp_netif_create_default_wifi_sta();
    s_ap = esp_netif_create_default_wifi_ap();

    /* AP: 192.168.4.1/24 */
    esp_netif_ip_info_t ip = {0};
    IP4_ADDR(&ip.ip, 192, 168, 4, 1);
    IP4_ADDR(&ip.gw, 192, 168, 4, 1);
    IP4_ADDR(&ip.netmask, 255, 255, 255, 0);
    esp_netif_dhcps_stop(s_ap);
    esp_netif_set_ip_info(s_ap, &ip);
    esp_netif_dhcps_start(s_ap);

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    esp_wifi_set_storage(WIFI_STORAGE_RAM); /* credentials live in our own config */
    esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL);
    esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL);

    uint8_t mac[6];
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    snprintf(s_ap_ssid, sizeof(s_ap_ssid), "LukeCam-%02X%02X", mac[4], mac[5]);
    if (lc_nvs_get_str("ap_pass", s_ap_pass, sizeof(s_ap_pass)) != ESP_OK || strlen(s_ap_pass) < 12) {
        gen_ap_pass(s_ap_pass, 14);
        lc_nvs_set_str("ap_pass", s_ap_pass);
    }

    esp_timer_create_args_t ta = {.callback = retry_cb, .name = "wifi_retry"};
    esp_timer_create(&ta, &s_retry_timer);

    esp_netif_set_hostname(s_sta, g_cfg.hostname);
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    if (g_cfg.sta_ssid[0]) {
        wifi_config_t sc = {0};
        strlcpy((char *)sc.sta.ssid, g_cfg.sta_ssid, sizeof(sc.sta.ssid));
        strlcpy((char *)sc.sta.password, g_cfg.sta_pass, sizeof(sc.sta.password));
        sc.sta.threshold.authmode = g_cfg.sta_pass[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
        sc.sta.pmf_cfg.capable = true;
        sc.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
        esp_wifi_set_config(WIFI_IF_STA, &sc);
    }
    ESP_ERROR_CHECK(esp_wifi_start());
    esp_wifi_set_ps(WIFI_PS_NONE); /* lowest latency for streaming */
    s_last_conn_change = esp_timer_get_time();
    lc_wifi_update_ap_policy();

    if (mdns_init() == ESP_OK) {
        mdns_hostname_set(g_cfg.hostname);
        mdns_instance_name_set(g_cfg.name);
        mdns_service_add(NULL, "_https", "_tcp", 443, NULL, 0);
    }
    xTaskCreate(policy_task, "wifi_policy", 3072, NULL, 3, NULL);
    return ESP_OK;
}

esp_err_t lc_wifi_connect(const char *ssid, const char *pass)
{
    lc_config_lock();
    strlcpy(g_cfg.sta_ssid, ssid, sizeof(g_cfg.sta_ssid));
    strlcpy(g_cfg.sta_pass, pass ? pass : "", sizeof(g_cfg.sta_pass));
    lc_config_save();
    lc_config_unlock();
    wifi_config_t sc = {0};
    strlcpy((char *)sc.sta.ssid, g_cfg.sta_ssid, sizeof(sc.sta.ssid));
    strlcpy((char *)sc.sta.password, g_cfg.sta_pass, sizeof(sc.sta.password));
    sc.sta.threshold.authmode = g_cfg.sta_pass[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    sc.sta.pmf_cfg.capable = true;
    sc.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
    esp_wifi_disconnect();
    esp_wifi_set_config(WIFI_IF_STA, &sc);
    s_retry = 0;
    s_last_conn_change = esp_timer_get_time();
    return esp_wifi_connect();
}

static const char *auth_name(wifi_auth_mode_t a)
{
    switch (a) {
    case WIFI_AUTH_OPEN: return "open";
    case WIFI_AUTH_WEP: return "WEP";
    case WIFI_AUTH_WPA_PSK: return "WPA";
    case WIFI_AUTH_WPA2_PSK: return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/WPA2";
    case WIFI_AUTH_WPA3_PSK: return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3";
    case WIFI_AUTH_WPA2_ENTERPRISE: return "Enterprise";
    default: return "other";
    }
}

cJSON *lc_wifi_scan_json(void)
{
    cJSON *arr = cJSON_CreateArray();
    if (xSemaphoreTake(s_scan_mx, pdMS_TO_TICKS(100)) != pdTRUE) return arr;
    wifi_scan_config_t sc = {.show_hidden = false};
    if (esp_wifi_scan_start(&sc, true) == ESP_OK) {
        uint16_t n = 20;
        wifi_ap_record_t *recs = calloc(n, sizeof(wifi_ap_record_t));
        if (recs && esp_wifi_scan_get_ap_records(&n, recs) == ESP_OK) {
            for (int i = 0; i < n; i++) {
                if (!recs[i].ssid[0]) continue;
                bool dup = false;
                for (int k = 0; k < i; k++) if (!strcmp((char *)recs[k].ssid, (char *)recs[i].ssid)) dup = true;
                if (dup) continue;
                cJSON *o = cJSON_CreateObject();
                cJSON_AddStringToObject(o, "ssid", (char *)recs[i].ssid);
                cJSON_AddNumberToObject(o, "rssi", recs[i].rssi);
                cJSON_AddStringToObject(o, "auth", auth_name(recs[i].authmode));
                cJSON_AddNumberToObject(o, "ch", recs[i].primary);
                cJSON_AddItemToArray(arr, o);
            }
        }
        free(recs);
    }
    xSemaphoreGive(s_scan_mx);
    return arr;
}

cJSON *lc_wifi_status_json(void)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "connected", s_connected);
    cJSON_AddStringToObject(o, "ssid", g_cfg.sta_ssid);
    cJSON_AddBoolToObject(o, "ap_on", s_ap_on);
    cJSON_AddStringToObject(o, "ap_ssid", s_ap_ssid);
    cJSON_AddStringToObject(o, "hostname", g_cfg.hostname);
    if (s_connected) {
        esp_netif_ip_info_t ip;
        char buf[16];
        if (esp_netif_get_ip_info(s_sta, &ip) == ESP_OK) {
            snprintf(buf, sizeof(buf), IPSTR, IP2STR(&ip.ip));
            cJSON_AddStringToObject(o, "ip", buf);
            snprintf(buf, sizeof(buf), IPSTR, IP2STR(&ip.gw));
            cJSON_AddStringToObject(o, "gateway", buf);
        }
        wifi_ap_record_t ap;
        if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
            cJSON_AddNumberToObject(o, "rssi", ap.rssi);
            cJSON_AddNumberToObject(o, "channel", ap.primary);
        }
    }
    uint8_t mac[6];
    char m[18];
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    snprintf(m, sizeof(m), MACSTR, MAC2STR(mac));
    cJSON_AddStringToObject(o, "mac", m);
    return o;
}

bool lc_wifi_sta_connected(void) { return s_connected; }
const char *lc_wifi_ap_ssid(void) { return s_ap_ssid; }
const char *lc_wifi_ap_pass(void) { return s_ap_pass; }
