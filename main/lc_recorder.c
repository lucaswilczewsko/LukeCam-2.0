#include "lc_recorder.h"
#include "lc_avi.h"
#include "lc_camera.h"
#include "lc_storage.h"
#include "lc_config.h"
#include "lc_audit.h"
#include "lc_motion.h"
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <dirent.h>
#include <sys/stat.h>
#include "esp_timer.h"

static const char *TAG = "recorder";

#define PRE_MAX_FRAMES 100
#define PRE_MAX_BYTES  (3 * 1024 * 1024)
#define MANUAL_MAX_US  (30LL * 60 * 1000000)

static volatile bool s_motion, s_manual, s_suspend, s_active, s_full;
static volatile bool s_suspended_ack;
static int64_t s_manual_since;
static int64_t s_post_until;
static char s_cur_path[96], s_cur_name[32], s_cur_day[9];
static char s_reason = 'C';
static uint32_t s_files_written;
static uint64_t s_bytes_written;
static char s_last_error[64];

/* ---------- prebuffer ---------- */
static lc_frame_t *s_pre[PRE_MAX_FRAMES];
static int s_pre_head, s_pre_count;
static size_t s_pre_bytes;

static void pre_clear(void)
{
    for (int i = 0; i < s_pre_count; i++) {
        int k = (s_pre_head - s_pre_count + i + PRE_MAX_FRAMES) % PRE_MAX_FRAMES;
        lc_frame_release(s_pre[k]);
        s_pre[k] = NULL;
    }
    s_pre_count = 0;
    s_pre_bytes = 0;
}

static void pre_push(lc_frame_t *f, int max_frames)
{
    if (max_frames <= 0) { pre_clear(); return; }
    while (s_pre_count > 0 && (s_pre_count >= max_frames || s_pre_bytes + f->len > PRE_MAX_BYTES)) {
        int k = (s_pre_head - s_pre_count + PRE_MAX_FRAMES) % PRE_MAX_FRAMES;
        s_pre_bytes -= s_pre[k]->len;
        lc_frame_release(s_pre[k]);
        s_pre[k] = NULL;
        s_pre_count--;
    }
    s_pre[s_pre_head] = lc_frame_ref(f);
    s_pre_head = (s_pre_head + 1) % PRE_MAX_FRAMES;
    s_pre_count++;
    s_pre_bytes += f->len;
}

/* ---------- helpers ---------- */
bool lc_recorder_valid_name(const char *f)
{
    /* HHMMSS_<dur>_<T>.avi */
    if (!lc_valid_fname(f)) return false;
    size_t n = strlen(f);
    if (n < 14 || n > 24 || strcmp(f + n - 4, ".avi") != 0) return false;
    for (int i = 0; i < 6; i++) if (!isdigit((unsigned char)f[i])) return false;
    return f[6] == '_';
}

static bool schedule_active(void)
{
    if (!g_cfg.sched_en || !lc_time_valid()) return true;
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    return (g_cfg.sched[tm.tm_wday] >> tm.tm_hour) & 1;
}

static void recover_tmp_files(void)
{
    if (!lc_storage_ready()) return;
    DIR *d = opendir(LC_DIR_REC);
    if (!d) return;
    struct dirent *de;
    char days[16][9];
    int nd = 0;
    while ((de = readdir(d)) && nd < 16)
        if (lc_valid_day(de->d_name)) strlcpy(days[nd++], de->d_name, 9);
    closedir(d);
    for (int i = 0; i < nd; i++) {
        char dir[48];
        snprintf(dir, sizeof(dir), LC_DIR_REC "/%s", days[i]);
        DIR *dd = opendir(dir);
        if (!dd) continue;
        char names[8][32];
        int nn = 0;
        while ((de = readdir(dd)) && nn < 8) {
            size_t l = strlen(de->d_name);
            if (l > 4 && l < 32 && strcmp(de->d_name + l - 4, ".tmp") == 0) strlcpy(names[nn++], de->d_name, 32);
        }
        closedir(dd);
        for (int k = 0; k < nn; k++) {
            char p[96], np[96];
            snprintf(p, sizeof(p), "%s/%s", dir, names[k]);
            int dur = lc_avi_repair(p);
            if (dur < 0) { unlink(p); continue; }
            /* names[k] = HHMMSS_T.tmp */
            snprintf(np, sizeof(np), "%s/%.6s_%d_%c.avi", dir, names[k], dur, names[k][7]);
            rename(p, np);
            lc_audit(LC_AUD_WARN, NULL, NULL, "recovered interrupted recording %s/%.6s", days[i], names[k]);
        }
    }
}

static bool open_file(lc_avi_writer_t *w, lc_frame_t *f, char reason)
{
    char dir[48], hms[7];
    struct tm tm;
    time_t now = time(NULL);
    localtime_r(&now, &tm);
    strftime(s_cur_day, sizeof(s_cur_day), "%Y%m%d", &tm);
    strftime(hms, sizeof(hms), "%H%M%S", &tm);
    snprintf(dir, sizeof(dir), LC_DIR_REC "/%s", s_cur_day);
    lc_mkdir_p(dir);
    snprintf(s_cur_name, sizeof(s_cur_name), "%s_%c.tmp", hms, reason);
    snprintf(s_cur_path, sizeof(s_cur_path), "%s/%s", dir, s_cur_name);
    if (lc_avi_open(w, s_cur_path, f->width, f->height, g_cfg.rec_fps) != ESP_OK) {
        snprintf(s_last_error, sizeof(s_last_error), "cannot create file");
        lc_storage_io_error();
        return false;
    }
    s_reason = reason;
    s_active = true;
    ESP_LOGI(TAG, "recording -> %s", s_cur_path);
    return true;
}

static void close_file(lc_avi_writer_t *w)
{
    if (!s_active) return;
    uint32_t dur = 0;
    esp_err_t e = lc_avi_close(w, &dur);
    s_active = false;
    if (e != ESP_OK) {
        snprintf(s_last_error, sizeof(s_last_error), "write error");
        lc_storage_io_error();
        lc_audit(LC_AUD_WARN, NULL, NULL, "recording write error");
    }
    char final[96];
    snprintf(final, sizeof(final), LC_DIR_REC "/%s/%.6s_%lu_%c.avi", s_cur_day, s_cur_name, (unsigned long)dur, s_reason);
    if (rename(s_cur_path, final) == 0) {
        struct stat st;
        if (stat(final, &st) == 0) s_bytes_written += st.st_size;
        s_files_written++;
        ESP_LOGI(TAG, "recording closed: %s", final);
    }
    s_cur_path[0] = 0;
}

static void rec_task(void *arg)
{
    lc_avi_writer_t w = {0};
    uint32_t last_seq = 0;
    int64_t seg_start = 0, last_space_check = 0;
    recover_tmp_files();

    for (;;) {
        int fps = g_cfg.rec_fps > 0 ? g_cfg.rec_fps : 10;
        int64_t tick_start = esp_timer_get_time();

        if (s_suspend) {
            close_file(&w);
            pre_clear();
            s_suspended_ack = true;
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        s_suspended_ack = false;

        int64_t now = esp_timer_get_time();
        if (s_manual && now - s_manual_since > MANUAL_MAX_US) s_manual = false;

        /* free space management every 30 s */
        if (lc_storage_ready() && now - last_space_check > 30LL * 1000000) {
            last_space_check = now;
            lc_storage_tick();
            uint64_t min_free = (uint64_t)g_cfg.min_free_mb << 20;
            uint64_t total = lc_storage_total_bytes();
            if (total && min_free > total / 4) min_free = total / 4; /* small cards */
            if (lc_storage_free_bytes() < min_free) {
                if (g_cfg.loop_overwrite) lc_storage_make_room(min_free + min_free / 4);
                s_full = lc_storage_free_bytes() < min_free / 2;
            } else {
                s_full = false;
            }
        }

        bool sched = schedule_active();
        bool motion_window = s_motion || now < s_post_until;
        bool want = !g_cfg.privacy && lc_storage_ready() && lc_camera_ready() && !s_full &&
                    (s_manual || (sched && g_cfg.rec_mode == LC_REC_CONTINUOUS) ||
                     (sched && g_cfg.rec_mode == LC_REC_MOTION && motion_window));
        char reason = s_manual ? 'R' : (g_cfg.rec_mode == LC_REC_CONTINUOUS ? 'C' : 'M');

        lc_frame_t *f = (g_cfg.privacy || !lc_camera_ready()) ? NULL : lc_frame_get(last_seq, 600);
        if (f) {
            last_seq = f->seq;
            if (!s_active) {
                int pre_frames = g_cfg.rec_mode == LC_REC_MOTION ? g_cfg.prerec_s * fps : 0;
                if (pre_frames > PRE_MAX_FRAMES) pre_frames = PRE_MAX_FRAMES;
                pre_push(f, pre_frames);
            }
        }

        if (want && !s_active && f) {
            if (open_file(&w, f, reason)) {
                seg_start = now;
                /* flush prebuffer (includes current frame) */
                if (s_pre_count > 0) {
                    for (int i = 0; i < s_pre_count; i++) {
                        lc_frame_t *p = s_pre[(s_pre_head - s_pre_count + i + PRE_MAX_FRAMES) % PRE_MAX_FRAMES];
                        lc_avi_add(&w, p->data, p->len, p->ts_us);
                    }
                    pre_clear();
                } else {
                    lc_avi_add(&w, f->data, f->len, f->ts_us);
                }
            }
        } else if (s_active && f) {
            bool size_changed = f->width != w.w || f->height != w.h;
            bool seg_done = now - seg_start > (int64_t)g_cfg.segment_min * 60 * 1000000;
            if (!want) {
                close_file(&w);
            } else if (size_changed || seg_done || w.err || reason != s_reason) {
                close_file(&w);
                if (open_file(&w, f, reason)) {
                    seg_start = now;
                    lc_avi_add(&w, f->data, f->len, f->ts_us);
                }
            } else if (lc_avi_add(&w, f->data, f->len, f->ts_us) != ESP_OK) {
                close_file(&w);
            }
        } else if (s_active && !want) {
            close_file(&w);
        }
        lc_frame_release(f);

        /* pace to recording fps */
        int64_t spent = esp_timer_get_time() - tick_start;
        int64_t period = 1000000 / fps;
        if (spent < period) vTaskDelay(pdMS_TO_TICKS((period - spent) / 1000) ?: 1);
        else taskYIELD();
    }
}

esp_err_t lc_recorder_init(void)
{
    xTaskCreatePinnedToCore(rec_task, "recorder", 6144, NULL, 5, NULL, 0);
    return ESP_OK;
}

void lc_recorder_motion(bool active)
{
    s_motion = active;
    if (!active) s_post_until = esp_timer_get_time() + (int64_t)g_cfg.postrec_s * 1000000;
}

void lc_recorder_manual(bool on)
{
    s_manual = on;
    if (on) s_manual_since = esp_timer_get_time();
}

void lc_recorder_suspend(bool suspend)
{
    s_suspend = suspend;
    if (suspend) {
        for (int i = 0; i < 50 && !s_suspended_ack; i++) vTaskDelay(pdMS_TO_TICKS(100));
    }
}

bool lc_recorder_active(void) { return s_active; }

cJSON *lc_recorder_status_json(void)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "recording", s_active);
    cJSON_AddBoolToObject(o, "manual", s_manual);
    cJSON_AddBoolToObject(o, "storage_full", s_full);
    cJSON_AddBoolToObject(o, "schedule_active", schedule_active());
    if (s_active) {
        char r[2] = {s_reason, 0};
        cJSON_AddStringToObject(o, "reason", r);
    }
    cJSON_AddNumberToObject(o, "files", s_files_written);
    cJSON_AddNumberToObject(o, "mb_written", (double)(s_bytes_written >> 20));
    cJSON_AddStringToObject(o, "last_error", s_last_error);
    return o;
}

cJSON *lc_recorder_list(const char *day)
{
    cJSON *arr = cJSON_CreateArray();
    if (!lc_storage_ready() || !lc_valid_day(day)) return arr;
    char dir[48];
    snprintf(dir, sizeof(dir), LC_DIR_REC "/%s", day);
    DIR *d = opendir(dir);
    if (!d) return arr;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (!lc_recorder_valid_name(de->d_name)) continue;
        char p[128];
        snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
        struct stat st;
        if (stat(p, &st) != 0) continue;
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "file", de->d_name);
        char t[9];
        snprintf(t, sizeof(t), "%.2s:%.2s:%.2s", de->d_name, de->d_name + 2, de->d_name + 4);
        cJSON_AddStringToObject(o, "time", t);
        int dur = atoi(de->d_name + 7);
        cJSON_AddNumberToObject(o, "dur", dur);
        const char *us = strrchr(de->d_name, '_');
        char ty[2] = {us ? us[1] : '?', 0};
        cJSON_AddStringToObject(o, "type", ty);
        cJSON_AddNumberToObject(o, "size", (double)st.st_size);
        cJSON_AddItemToArray(arr, o);
    }
    closedir(d);
    return arr;
}
