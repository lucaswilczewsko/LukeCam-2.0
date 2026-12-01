#include "lc_events.h"
#include "lc_camera.h"
#include "lc_storage.h"
#include "lc_config.h"
#include "lc_audit.h"
#include <stdio.h>
#include <stdlib.h>
#include "freertos/queue.h"
#include "esp_http_client.h"
#include "esp_crt_bundle.h"
#include "mbedtls/md.h"
#include "esp_heap_caps.h"


#define RAM_EVENTS 50

typedef struct {
    uint32_t id;
    time_t ts;
    time_t end;
    uint8_t type;
    uint8_t level;
    char day[9];
    char snap[16];
    char text[48];
} evt_t;

typedef struct {
    lc_evt_type_t type;
    int level;
    char text[48];
    lc_frame_t *frame;
} evt_msg_t;

static QueueHandle_t s_q;
static evt_t s_ram[RAM_EVENTS];
static int s_head, s_count;
static uint32_t s_next_id;
static uint32_t s_open_motion_id;
static SemaphoreHandle_t s_mx;

static const char *type_name(int t)
{
    switch (t) {
    case LC_EVT_MOTION: return "motion";
    case LC_EVT_SNAPSHOT: return "snapshot";
    default: return "system";
    }
}

/* ---------------- webhook ---------------- */
static int webhook_send(const char *body)
{
    lc_config_lock();
    char url[161], secret[65];
    strlcpy(url, g_cfg.webhook_url, sizeof(url));
    strlcpy(secret, g_cfg.webhook_secret, sizeof(secret));
    lc_config_unlock();
    if (!url[0]) return -1;
    esp_http_client_config_t c = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .timeout_ms = 6000,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .disable_auto_redirect = true,
    };
    esp_http_client_handle_t h = esp_http_client_init(&c);
    if (!h) return -2;
    esp_http_client_set_header(h, "Content-Type", "application/json");
    esp_http_client_set_header(h, "User-Agent", "LukeCam/2");
    if (secret[0]) {
        uint8_t mac[32];
        char hex[65], hdr[80];
        mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), (const uint8_t *)secret, strlen(secret),
                        (const uint8_t *)body, strlen(body), mac);
        lc_hex(mac, 32, hex);
        snprintf(hdr, sizeof(hdr), "sha256=%s", hex);
        esp_http_client_set_header(h, "X-LukeCam-Signature", hdr);
    }
    memset(secret, 0, sizeof(secret));
    esp_http_client_set_post_field(h, body, strlen(body));
    int status = -3;
    if (esp_http_client_perform(h) == ESP_OK) status = esp_http_client_get_status_code(h);
    esp_http_client_cleanup(h);
    return status;
}

static void webhook_event(const evt_t *e)
{
    if (!g_cfg.webhook_en || !g_cfg.webhook_url[0]) return;
    char body[320];
    snprintf(body, sizeof(body),
             "{\"device\":\"%s\",\"event\":\"%s\",\"id\":%lu,\"ts\":%lld,\"level\":%d,\"text\":\"%s\"}",
             g_cfg.hostname, type_name(e->type), (unsigned long)e->id, (long long)e->ts, e->level, e->text);
    int st = webhook_send(body);
    if (st < 200 || st >= 300) lc_audit(LC_AUD_WARN, NULL, NULL, "webhook delivery failed (%d)", st);
}

int lc_webhook_test(void)
{
    char body[200];
    snprintf(body, sizeof(body), "{\"device\":\"%s\",\"event\":\"test\",\"ts\":%lld}", g_cfg.hostname,
             (long long)time(NULL));
    return webhook_send(body);
}

/* ---------------- persistence ---------------- */
static void append_jsonl(const evt_t *e, bool end_record)
{
    if (!lc_storage_ready()) return;
    char path[64];
    snprintf(path, sizeof(path), LC_DIR_EVT "/%s.jsonl", e->day);
    FILE *f = fopen(path, "a");
    if (!f) { lc_storage_io_error(); return; }
    if (end_record) fprintf(f, "{\"id\":%lu,\"end\":%lld}\n", (unsigned long)e->id, (long long)e->end);
    else
        fprintf(f, "{\"id\":%lu,\"ts\":%lld,\"type\":\"%s\",\"level\":%d,\"snap\":\"%s\",\"text\":\"%s\"}\n",
                (unsigned long)e->id, (long long)e->ts, type_name(e->type), e->level, e->snap, e->text);
    fclose(f);
}

static void save_snapshot(evt_t *e, lc_frame_t *fr)
{
    if (!fr || !lc_storage_ready()) return;
    char dir[48], path[80], hms[7];
    struct tm tm;
    localtime_r(&e->ts, &tm);
    strftime(hms, sizeof(hms), "%H%M%S", &tm);
    snprintf(dir, sizeof(dir), LC_DIR_EVT "/%s", e->day);
    lc_mkdir_p(dir);
    snprintf(e->snap, sizeof(e->snap), "%s_%lu.jpg", hms, (unsigned long)(e->id % 10000));
    snprintf(path, sizeof(path), "%s/%s", dir, e->snap);
    FILE *f = fopen(path, "wb");
    if (!f) { e->snap[0] = 0; lc_storage_io_error(); return; }
    if (fwrite(fr->data, 1, fr->len, f) != fr->len) { e->snap[0] = 0; lc_storage_io_error(); }
    fclose(f);
}

static void event_task(void *arg)
{
    evt_msg_t m;
    for (;;) {
        if (xQueueReceive(s_q, &m, portMAX_DELAY) != pdTRUE) continue;
        if (m.type == LC_EVT_MOTION_END) {
            xSemaphoreTake(s_mx, portMAX_DELAY);
            evt_t copy = {0};
            bool found = false;
            for (int i = 0; i < s_count; i++) {
                evt_t *e = &s_ram[(s_head - 1 - i + RAM_EVENTS) % RAM_EVENTS];
                if (e->id == s_open_motion_id) { e->end = time(NULL); copy = *e; found = true; break; }
            }
            xSemaphoreGive(s_mx);
            if (found) append_jsonl(&copy, true);
            continue;
        }
        evt_t e = {0};
        e.id = s_next_id++;
        e.ts = time(NULL);
        e.type = m.type;
        e.level = m.level;
        strlcpy(e.text, m.text, sizeof(e.text));
        lc_time_day_str(e.day);
        if (m.frame) {
            save_snapshot(&e, m.frame);
            lc_frame_release(m.frame);
        }
        xSemaphoreTake(s_mx, portMAX_DELAY);
        s_ram[s_head] = e;
        s_head = (s_head + 1) % RAM_EVENTS;
        if (s_count < RAM_EVENTS) s_count++;
        if (e.type == LC_EVT_MOTION) s_open_motion_id = e.id;
        xSemaphoreGive(s_mx);
        append_jsonl(&e, false);
        webhook_event(&e);
    }
}

esp_err_t lc_events_init(void)
{
    s_mx = xSemaphoreCreateMutex();
    s_q = xQueueCreate(8, sizeof(evt_msg_t));
    s_next_id = (uint32_t)time(NULL);
    if (s_next_id < 1000) s_next_id = 1000;
    LC_TASK_PSRAM(event_task, "events", 6144, NULL, 3, tskNO_AFFINITY);
    return ESP_OK;
}

void lc_events_post(lc_evt_type_t type, int level, const char *text)
{
    evt_msg_t m = {.type = type, .level = level};
    if (text) strlcpy(m.text, text, sizeof(m.text));
    if ((type == LC_EVT_MOTION && g_cfg.motion_snapshot) || type == LC_EVT_SNAPSHOT) m.frame = lc_frame_get(0, 0);
    if (xQueueSend(s_q, &m, 0) != pdTRUE) lc_frame_release(m.frame);
}

static cJSON *evt_json(const evt_t *e)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "id", e->id);
    cJSON_AddNumberToObject(o, "ts", (double)e->ts);
    if (e->end) cJSON_AddNumberToObject(o, "dur", (double)(e->end - e->ts));
    cJSON_AddStringToObject(o, "type", type_name(e->type));
    cJSON_AddNumberToObject(o, "level", e->level);
    cJSON_AddStringToObject(o, "day", e->day);
    cJSON_AddStringToObject(o, "snap", e->snap);
    cJSON_AddStringToObject(o, "text", e->text);
    return o;
}

cJSON *lc_events_json(const char *day, int limit)
{
    cJSON *arr = cJSON_CreateArray();
    if (!day) {
        xSemaphoreTake(s_mx, portMAX_DELAY);
        for (int i = 0; i < s_count && i < limit; i++)
            cJSON_AddItemToArray(arr, evt_json(&s_ram[(s_head - 1 - i + RAM_EVENTS) % RAM_EVENTS]));
        xSemaphoreGive(s_mx);
        return arr;
    }
    if (!lc_storage_ready() || !lc_valid_day(day)) return arr;
    char path[64];
    snprintf(path, sizeof(path), LC_DIR_EVT "/%s.jsonl", day);
    FILE *f = fopen(path, "r");
    if (!f) return arr;
    char line[320];
    cJSON *tmp = cJSON_CreateArray();
    while (fgets(line, sizeof(line), f)) {
        cJSON *o = cJSON_Parse(line);
        if (!o) continue;
        cJSON *end = cJSON_GetObjectItem(o, "end");
        cJSON *id = cJSON_GetObjectItem(o, "id");
        if (end && id) {
            cJSON *it;
            cJSON_ArrayForEach(it, tmp) {
                cJSON *iid = cJSON_GetObjectItem(it, "id");
                cJSON *ts = cJSON_GetObjectItem(it, "ts");
                if (iid && ts && iid->valuedouble == id->valuedouble)
                    cJSON_AddNumberToObject(it, "dur", end->valuedouble - ts->valuedouble);
            }
            cJSON_Delete(o);
            continue;
        }
        cJSON_AddStringToObject(o, "day", day);
        cJSON_AddItemToArray(tmp, o);
        if (cJSON_GetArraySize(tmp) > 1000) cJSON_DeleteItemFromArray(tmp, 0);
    }
    fclose(f);
    /* newest first, limited */
    int n = cJSON_GetArraySize(tmp);
    for (int i = n - 1, k = 0; i >= 0 && k < limit; i--, k++)
        cJSON_AddItemToArray(arr, cJSON_Duplicate(cJSON_GetArrayItem(tmp, i), true));
    cJSON_Delete(tmp);
    return arr;
}
