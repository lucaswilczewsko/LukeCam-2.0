#include "lc_config.h"
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include "nvs_flash.h"
#include "nvs.h"
#include "esp_mac.h"
#include "esp_camera.h"

static const char *TAG = "lc_cfg";
#define NVS_NS "lukecam"

lc_config_t g_cfg;
static SemaphoreHandle_t s_lock;

void lc_config_lock(void) { xSemaphoreTakeRecursive(s_lock, portMAX_DELAY); }
void lc_config_unlock(void) { xSemaphoreGiveRecursive(s_lock); }

/* ---------- NVS helpers ---------- */
esp_err_t lc_nvs_get_str(const char *key, char *out, size_t len)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READONLY, &h);
    if (e != ESP_OK) return e;
    e = nvs_get_str(h, key, out, &len);
    nvs_close(h);
    return e;
}

esp_err_t lc_nvs_set_str(const char *key, const char *val)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    e = nvs_set_str(h, key, val);
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}

esp_err_t lc_nvs_get_blob(const char *key, void *out, size_t *len)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READONLY, &h);
    if (e != ESP_OK) return e;
    e = nvs_get_blob(h, key, out, len);
    nvs_close(h);
    return e;
}

esp_err_t lc_nvs_set_blob(const char *key, const void *val, size_t len)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    e = nvs_set_blob(h, key, val, len);
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}

esp_err_t lc_nvs_erase_all(void)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    e = nvs_erase_all(h);
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}

/* ---------- defaults ---------- */
static void set_defaults(lc_config_t *c)
{
    memset(c, 0, sizeof(*c));
    uint8_t mac[6];
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    snprintf(c->name, sizeof(c->name), "LukeCam %02X%02X", mac[4], mac[5]);
    snprintf(c->hostname, sizeof(c->hostname), "lukecam-%02x%02x", mac[4], mac[5]);
    strcpy(c->tz, "CET-1CEST,M3.5.0,M10.5.0/3");
    strcpy(c->ntp, "pool.ntp.org");
    c->framesize = FRAMESIZE_VGA;
    c->quality = 12;
    c->stream_fps = 15;
    c->gainceiling = 2;
    c->rec_mode = LC_REC_MOTION;
    c->rec_fps = 10;
    c->segment_min = 5;
    c->prerec_s = 3;
    c->postrec_s = 15;
    c->loop_overwrite = true;
    c->min_free_mb = 1024;
    c->sched_en = false;
    for (int i = 0; i < 7; i++) c->sched[i] = 0xFFFFFF;
    c->motion_en = true;
    c->motion_sens = 50;
    c->motion_zones = 0xFFFFFFFFFFFFULL; /* all 48 cells */
    c->motion_snapshot = true;
    c->motion_cooldown_s = 20;
    c->session_idle_min = 30;
    c->status_led = false;
}

/* ---------- validation helpers ---------- */
static bool printable(const char *s, bool allow_space)
{
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if (ch < 0x20 || ch == 0x7f) return false;
        if (!allow_space && ch == ' ') return false;
    }
    return true;
}

static bool valid_hostname(const char *s)
{
    size_t n = strlen(s);
    if (n < 1 || n > 32 || s[0] == '-' || s[n - 1] == '-') return false;
    for (size_t i = 0; i < n; i++)
        if (!(isalnum((unsigned char)s[i]) || s[i] == '-')) return false;
    return true;
}

#define ERR(...) do { snprintf(err, errlen, __VA_ARGS__); return ESP_ERR_INVALID_ARG; } while (0)

static esp_err_t get_int(const cJSON *j, const char *k, int lo, int hi, int *dst, char *err, size_t errlen)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(j, k);
    if (!v) return ESP_OK;
    if (!cJSON_IsNumber(v)) ERR("%s must be a number", k);
    double d = v->valuedouble;
    if (d < lo || d > hi || d != (int)d) ERR("%s must be an integer %d..%d", k, lo, hi);
    *dst = (int)d;
    return ESP_OK;
}

static esp_err_t get_bool(const cJSON *j, const char *k, bool *dst, char *err, size_t errlen)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(j, k);
    if (!v) return ESP_OK;
    if (!cJSON_IsBool(v)) ERR("%s must be true/false", k);
    *dst = cJSON_IsTrue(v);
    return ESP_OK;
}

static esp_err_t get_str(const cJSON *j, const char *k, char *dst, size_t cap, size_t minlen,
                         bool allow_space, char *err, size_t errlen)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(j, k);
    if (!v) return ESP_OK;
    if (!cJSON_IsString(v)) ERR("%s must be a string", k);
    size_t n = strlen(v->valuestring);
    if (n < minlen || n >= cap) ERR("%s length must be %u..%u", k, (unsigned)minlen, (unsigned)(cap - 1));
    if (!printable(v->valuestring, allow_space)) ERR("%s contains invalid characters", k);
    strcpy(dst, v->valuestring);
    return ESP_OK;
}

#define TRY(x) do { esp_err_t _e = (x); if (_e != ESP_OK) return _e; } while (0)

static esp_err_t apply(lc_config_t *c, const cJSON *j, char *err, size_t errlen)
{
    TRY(get_str(j, "name", c->name, sizeof(c->name), 1, true, err, errlen));
    {
        char hn[33];
        strcpy(hn, c->hostname);
        TRY(get_str(j, "hostname", hn, sizeof(hn), 1, false, err, errlen));
        if (!valid_hostname(hn)) ERR("hostname may contain only letters, digits and '-'");
        strcpy(c->hostname, hn);
    }
    TRY(get_str(j, "tz", c->tz, sizeof(c->tz), 1, false, err, errlen));
    TRY(get_str(j, "ntp", c->ntp, sizeof(c->ntp), 1, false, err, errlen));
    TRY(get_str(j, "sta_ssid", c->sta_ssid, sizeof(c->sta_ssid), 0, true, err, errlen));
    TRY(get_str(j, "sta_pass", c->sta_pass, sizeof(c->sta_pass), 0, true, err, errlen));

    TRY(get_int(j, "framesize", FRAMESIZE_QVGA, FRAMESIZE_UXGA, &c->framesize, err, errlen));
    TRY(get_int(j, "quality", 6, 40, &c->quality, err, errlen));
    TRY(get_int(j, "brightness", -2, 2, &c->brightness, err, errlen));
    TRY(get_int(j, "contrast", -2, 2, &c->contrast, err, errlen));
    TRY(get_int(j, "saturation", -2, 2, &c->saturation, err, errlen));
    TRY(get_int(j, "wb_mode", 0, 4, &c->wb_mode, err, errlen));
    TRY(get_bool(j, "hmirror", &c->hmirror, err, errlen));
    TRY(get_bool(j, "vflip", &c->vflip, err, errlen));
    TRY(get_int(j, "ae_level", -2, 2, &c->ae_level, err, errlen));
    TRY(get_int(j, "gainceiling", 0, 6, &c->gainceiling, err, errlen));
    TRY(get_int(j, "special_effect", 0, 6, &c->special_effect, err, errlen));
    TRY(get_bool(j, "night_mode", &c->night_mode, err, errlen));
    TRY(get_int(j, "stream_fps", 1, 30, &c->stream_fps, err, errlen));

    TRY(get_int(j, "rec_mode", 0, 2, &c->rec_mode, err, errlen));
    TRY(get_int(j, "rec_fps", 1, 20, &c->rec_fps, err, errlen));
    TRY(get_int(j, "segment_min", 1, 30, &c->segment_min, err, errlen));
    TRY(get_int(j, "prerec_s", 0, 10, &c->prerec_s, err, errlen));
    TRY(get_int(j, "postrec_s", 5, 120, &c->postrec_s, err, errlen));
    TRY(get_bool(j, "loop_overwrite", &c->loop_overwrite, err, errlen));
    TRY(get_int(j, "min_free_mb", 100, 16384, &c->min_free_mb, err, errlen));
    TRY(get_bool(j, "sched_en", &c->sched_en, err, errlen));
    const cJSON *s = cJSON_GetObjectItemCaseSensitive(j, "sched");
    if (s) {
        if (!cJSON_IsArray(s) || cJSON_GetArraySize(s) != 7) ERR("sched must be an array of 7 numbers");
        uint32_t tmp[7];
        for (int i = 0; i < 7; i++) {
            const cJSON *d = cJSON_GetArrayItem(s, i);
            if (!cJSON_IsNumber(d) || d->valuedouble < 0 || d->valuedouble > 0xFFFFFF) ERR("sched[%d] invalid", i);
            tmp[i] = (uint32_t)d->valuedouble;
        }
        memcpy(c->sched, tmp, sizeof(tmp));
    }

    TRY(get_bool(j, "motion_en", &c->motion_en, err, errlen));
    TRY(get_int(j, "motion_sens", 1, 100, &c->motion_sens, err, errlen));
    const cJSON *z = cJSON_GetObjectItemCaseSensitive(j, "motion_zones");
    if (z) {
        /* hex string (48-bit) to avoid double precision issues */
        if (!cJSON_IsString(z) || strlen(z->valuestring) > 12 || strlen(z->valuestring) == 0) ERR("motion_zones must be a hex string");
        char *end;
        unsigned long long v = strtoull(z->valuestring, &end, 16);
        if (*end) ERR("motion_zones must be a hex string");
        c->motion_zones = v & 0xFFFFFFFFFFFFULL;
    }
    TRY(get_bool(j, "motion_snapshot", &c->motion_snapshot, err, errlen));
    TRY(get_int(j, "motion_cooldown_s", 5, 300, &c->motion_cooldown_s, err, errlen));

    TRY(get_bool(j, "privacy", &c->privacy, err, errlen));
    TRY(get_bool(j, "status_led", &c->status_led, err, errlen));

    TRY(get_bool(j, "webhook_en", &c->webhook_en, err, errlen));
    {
        char url[161];
        strcpy(url, c->webhook_url);
        TRY(get_str(j, "webhook_url", url, sizeof(url), 0, false, err, errlen));
        if (url[0] && strncmp(url, "https://", 8) != 0 && strncmp(url, "http://", 7) != 0)
            ERR("webhook_url must start with https:// or http://");
        strcpy(c->webhook_url, url);
    }
    TRY(get_str(j, "webhook_secret", c->webhook_secret, sizeof(c->webhook_secret), 0, false, err, errlen));
    TRY(get_int(j, "session_idle_min", 5, 240, &c->session_idle_min, err, errlen));
    return ESP_OK;
}

esp_err_t lc_config_apply_json(const cJSON *j, char *err, size_t errlen)
{
    if (!cJSON_IsObject(j)) { snprintf(err, errlen, "expected JSON object"); return ESP_ERR_INVALID_ARG; }
    lc_config_lock();
    lc_config_t tmp = g_cfg;           /* all-or-nothing */
    esp_err_t e = apply(&tmp, j, err, errlen);
    if (e == ESP_OK) g_cfg = tmp;
    lc_config_unlock();
    memset(&tmp, 0, sizeof(tmp));
    return e;
}

cJSON *lc_config_to_json(bool include_secrets)
{
    cJSON *j = cJSON_CreateObject();
    lc_config_lock();
    lc_config_t *c = &g_cfg;
    cJSON_AddStringToObject(j, "name", c->name);
    cJSON_AddStringToObject(j, "hostname", c->hostname);
    cJSON_AddStringToObject(j, "tz", c->tz);
    cJSON_AddStringToObject(j, "ntp", c->ntp);
    cJSON_AddStringToObject(j, "sta_ssid", c->sta_ssid);
    cJSON_AddNumberToObject(j, "framesize", c->framesize);
    cJSON_AddNumberToObject(j, "quality", c->quality);
    cJSON_AddNumberToObject(j, "brightness", c->brightness);
    cJSON_AddNumberToObject(j, "contrast", c->contrast);
    cJSON_AddNumberToObject(j, "saturation", c->saturation);
    cJSON_AddNumberToObject(j, "wb_mode", c->wb_mode);
    cJSON_AddBoolToObject(j, "hmirror", c->hmirror);
    cJSON_AddBoolToObject(j, "vflip", c->vflip);
    cJSON_AddNumberToObject(j, "ae_level", c->ae_level);
    cJSON_AddNumberToObject(j, "gainceiling", c->gainceiling);
    cJSON_AddNumberToObject(j, "special_effect", c->special_effect);
    cJSON_AddBoolToObject(j, "night_mode", c->night_mode);
    cJSON_AddNumberToObject(j, "stream_fps", c->stream_fps);
    cJSON_AddNumberToObject(j, "rec_mode", c->rec_mode);
    cJSON_AddNumberToObject(j, "rec_fps", c->rec_fps);
    cJSON_AddNumberToObject(j, "segment_min", c->segment_min);
    cJSON_AddNumberToObject(j, "prerec_s", c->prerec_s);
    cJSON_AddNumberToObject(j, "postrec_s", c->postrec_s);
    cJSON_AddBoolToObject(j, "loop_overwrite", c->loop_overwrite);
    cJSON_AddNumberToObject(j, "min_free_mb", c->min_free_mb);
    cJSON_AddBoolToObject(j, "sched_en", c->sched_en);
    cJSON *s = cJSON_AddArrayToObject(j, "sched");
    for (int i = 0; i < 7; i++) cJSON_AddItemToArray(s, cJSON_CreateNumber(c->sched[i]));
    cJSON_AddBoolToObject(j, "motion_en", c->motion_en);
    cJSON_AddNumberToObject(j, "motion_sens", c->motion_sens);
    char zh[16];
    snprintf(zh, sizeof(zh), "%012llx", (unsigned long long)c->motion_zones);
    cJSON_AddStringToObject(j, "motion_zones", zh);
    cJSON_AddBoolToObject(j, "motion_snapshot", c->motion_snapshot);
    cJSON_AddNumberToObject(j, "motion_cooldown_s", c->motion_cooldown_s);
    cJSON_AddBoolToObject(j, "privacy", c->privacy);
    cJSON_AddBoolToObject(j, "status_led", c->status_led);
    cJSON_AddBoolToObject(j, "webhook_en", c->webhook_en);
    cJSON_AddStringToObject(j, "webhook_url", c->webhook_url);
    cJSON_AddBoolToObject(j, "webhook_secret_set", c->webhook_secret[0] != 0);
    cJSON_AddNumberToObject(j, "session_idle_min", c->session_idle_min);
    if (include_secrets) {
        cJSON_AddStringToObject(j, "sta_pass", c->sta_pass);
        cJSON_AddStringToObject(j, "webhook_secret", c->webhook_secret);
    }
    lc_config_unlock();
    return j;
}

esp_err_t lc_config_save(void)
{
    cJSON *j = lc_config_to_json(true);
    char *txt = cJSON_PrintUnformatted(j);
    cJSON_Delete(j);
    if (!txt) return ESP_ERR_NO_MEM;
    esp_err_t e = lc_nvs_set_str("cfg", txt);
    memset(txt, 0, strlen(txt));
    cJSON_free(txt);
    if (e != ESP_OK) ESP_LOGE(TAG, "save failed: %s", esp_err_to_name(e));
    return e;
}

void lc_config_init(void)
{
    s_lock = xSemaphoreCreateRecursiveMutex();
    set_defaults(&g_cfg);
    size_t len = 4096;
    char *buf = calloc(1, len);
    if (buf && lc_nvs_get_str("cfg", buf, len) == ESP_OK) {
        cJSON *j = cJSON_Parse(buf);
        char err[96];
        if (j && lc_config_apply_json(j, err, sizeof(err)) == ESP_OK) {
            ESP_LOGI(TAG, "config loaded");
        } else {
            ESP_LOGW(TAG, "stored config invalid (%s), using defaults", j ? err : "parse");
        }
        cJSON_Delete(j);
        memset(buf, 0, len);
    } else {
        ESP_LOGI(TAG, "no stored config, using defaults");
    }
    free(buf);
    setenv("TZ", g_cfg.tz, 1);
    tzset();
}
