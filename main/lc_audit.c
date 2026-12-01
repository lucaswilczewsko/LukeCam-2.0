#include "lc_audit.h"
#include "lc_storage.h"
#include <stdio.h>
#include <stdarg.h>
#include <sys/stat.h>
#include "esp_timer.h"

static const char *TAG = "audit";

#define AUD_MAX 200
#define AUD_FILE LC_DIR_SYS "/audit.log"
#define AUD_FILE_OLD LC_DIR_SYS "/audit.1.log"
#define AUD_FILE_MAX (512 * 1024)

typedef struct {
    time_t ts;
    uint32_t uptime_s;
    uint8_t lvl;
    char user[24];
    char ip[40];
    char msg[96];
} aud_t;

static aud_t *s_ring;
static int s_head, s_count, s_unflushed;
static SemaphoreHandle_t s_mx;

void lc_audit_init(void)
{
    s_ring = heap_caps_calloc(AUD_MAX, sizeof(aud_t), MALLOC_CAP_SPIRAM);
    s_mx = xSemaphoreCreateMutex();
}

void lc_audit(lc_aud_level_t lvl, const char *user, const char *ip, const char *fmt, ...)
{
    aud_t e = {0};
    e.ts = time(NULL);
    e.uptime_s = (uint32_t)(esp_timer_get_time() / 1000000);
    e.lvl = lvl;
    if (user) strlcpy(e.user, user, sizeof(e.user));
    if (ip) strlcpy(e.ip, ip, sizeof(e.ip));
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(e.msg, sizeof(e.msg), fmt, ap);
    va_end(ap);
    if (lvl == LC_AUD_INFO) ESP_LOGI(TAG, "[%s@%s] %s", e.user, e.ip, e.msg);
    else ESP_LOGW(TAG, "[%s@%s] %s", e.user, e.ip, e.msg);
    if (!s_ring) return;
    xSemaphoreTake(s_mx, portMAX_DELAY);
    s_ring[s_head] = e;
    s_head = (s_head + 1) % AUD_MAX;
    if (s_count < AUD_MAX) s_count++;
    if (s_unflushed < AUD_MAX) s_unflushed++;
    xSemaphoreGive(s_mx);
}

static const char *lvl_name(int l) { return l == LC_AUD_SEC ? "security" : l == LC_AUD_WARN ? "warning" : "info"; }

cJSON *lc_audit_to_json(void)
{
    cJSON *arr = cJSON_CreateArray();
    if (!s_ring) return arr;
    xSemaphoreTake(s_mx, portMAX_DELAY);
    for (int i = 0; i < s_count; i++) {
        int idx = (s_head - 1 - i + AUD_MAX) % AUD_MAX; /* newest first */
        aud_t *e = &s_ring[idx];
        cJSON *o = cJSON_CreateObject();
        cJSON_AddNumberToObject(o, "ts", lc_time_valid() || e->ts > 1704067200 ? (double)e->ts : 0);
        cJSON_AddNumberToObject(o, "up", e->uptime_s);
        cJSON_AddStringToObject(o, "level", lvl_name(e->lvl));
        cJSON_AddStringToObject(o, "user", e->user);
        cJSON_AddStringToObject(o, "ip", e->ip);
        cJSON_AddStringToObject(o, "msg", e->msg);
        cJSON_AddItemToArray(arr, o);
    }
    xSemaphoreGive(s_mx);
    return arr;
}

void lc_audit_flush(void)
{
    if (!s_ring || !lc_storage_ready() || s_unflushed == 0) return;
    xSemaphoreTake(s_mx, portMAX_DELAY);
    int n = s_unflushed;
    aud_t *copy = heap_caps_malloc(n * sizeof(aud_t), MALLOC_CAP_SPIRAM);
    if (copy) {
        for (int i = 0; i < n; i++) copy[i] = s_ring[(s_head - n + i + AUD_MAX) % AUD_MAX];
        s_unflushed = 0;
    }
    xSemaphoreGive(s_mx);
    if (!copy) return;

    struct stat st;
    if (stat(AUD_FILE, &st) == 0 && st.st_size > AUD_FILE_MAX) {
        unlink(AUD_FILE_OLD);
        rename(AUD_FILE, AUD_FILE_OLD);
    }
    FILE *f = fopen(AUD_FILE, "a");
    if (f) {
        for (int i = 0; i < n; i++) {
            char tb[24] = "-";
            if (copy[i].ts > 1704067200) {
                struct tm tm;
                localtime_r(&copy[i].ts, &tm);
                strftime(tb, sizeof(tb), "%Y-%m-%d %H:%M:%S", &tm);
            }
            fprintf(f, "%s up=%lu %s user=%s ip=%s %s\n", tb, (unsigned long)copy[i].uptime_s,
                    lvl_name(copy[i].lvl), copy[i].user[0] ? copy[i].user : "-",
                    copy[i].ip[0] ? copy[i].ip : "-", copy[i].msg);
        }
        fclose(f);
    }
    free(copy);
}
