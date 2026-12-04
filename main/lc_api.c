/*
 * REST API. Every handler authenticates through lc_http_auth() (session cookie,
 * role check, CSRF for state-changing requests) except the explicitly public
 * setup/login endpoints, which are rate limited.
 */
#include "lc_http.h"
#include "lc_config.h"
#include "lc_auth.h"
#include "lc_audit.h"
#include "lc_camera.h"
#include "lc_motion.h"
#include "lc_recorder.h"
#include "lc_storage.h"
#include "lc_events.h"
#include "lc_wifi.h"
#include "lc_tls.h"
#include "lc_ota.h"
#include "lc_led.h"
#include "lc_avi.h"
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>
#include <sys/stat.h>
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_app_desc.h"
#include "esp_ota_ops.h"
#include "esp_chip_info.h"
#include "esp_heap_caps.h"
#include "esp_idf_version.h"
#include "driver/temperature_sensor.h"
#include "lwip/sockets.h"

static const char *TAG = "api";

static temperature_sensor_handle_t s_temp;

/* ------------------------------------------------------------------ utils */
static void restart_task(void *arg)
{
    /* A deliberate restart requested through the authenticated portal proves the new image works
     * (TLS, auth, API); confirm it so a quick restart after an update does not trigger rollback. */
    if (arg) lc_ota_mark_valid();
    vTaskDelay(pdMS_TO_TICKS(1500));
    lc_recorder_suspend(true);
    lc_audit_flush();
    esp_restart();
}

static void schedule_restart(void) { xTaskCreate(restart_task, "restart", 4096, (void *)1, 10, NULL); }

/* Re-authentication for dangerous operations. */
static bool confirm_password(httpd_req_t *req, const lc_auth_ctx_t *ctx, const char *pw)
{
    if (!pw || !lc_auth_check_password(ctx->s.user, pw)) {
        lc_audit(LC_AUD_SEC, ctx->s.user, ctx->ip, "re-authentication failed for %.40s", req->uri);
        lc_http_error(req, 403, "current password is incorrect");
        return false;
    }
    return true;
}

static void url_decode(char *s)
{
    char *o = s;
    for (; *s; s++, o++) {
        if (*s == '%' && s[1] && s[2]) {
            char h[3] = {s[1], s[2], 0};
            *o = (char)strtol(h, NULL, 16);
            s += 2;
        } else if (*s == '+') {
            *o = ' ';
        } else {
            *o = *s;
        }
    }
    *o = 0;
}

static const char *role_name(lc_role_t r) { return r == LC_ROLE_ADMIN ? "admin" : "viewer"; }

/* ------------------------------------------------------------ setup/auth */
static esp_err_t h_setup_state(httpd_req_t *req)
{
    if (!lc_http_host_ok(req)) return lc_http_error(req, 421, "unexpected Host header");
    cJSON *j = cJSON_CreateObject();
    cJSON_AddBoolToObject(j, "setup_required", !lc_auth_has_users());
    cJSON_AddStringToObject(j, "name", g_cfg.name);
    cJSON_AddStringToObject(j, "product", LC_PRODUCT);
    return lc_http_json(req, 200, j);
}

static esp_err_t h_setup(httpd_req_t *req)
{
    char ip[40];
    lc_http_client_ip(req, ip, sizeof(ip));
    if (!lc_http_host_ok(req)) return lc_http_error(req, 421, "unexpected Host header");
    if (lc_auth_has_users()) return lc_http_error(req, 409, "device already set up");
    cJSON *j = lc_http_read_json(req, 1024);
    if (!j) return ESP_OK;
    const char *user = lc_json_str(j, "user"), *pass = lc_json_str(j, "pass");
    const char *why = NULL;
    if (lc_auth_add_user(user, pass, LC_ROLE_ADMIN, false, &why) != ESP_OK) {
        cJSON_Delete(j);
        return lc_http_error(req, 400, why ? why : "invalid");
    }
    /* optional: device name, timezone */
    cJSON *cfg = cJSON_CreateObject();
    const char *name = lc_json_str(j, "name"), *tz = lc_json_str(j, "tz");
    if (name) cJSON_AddStringToObject(cfg, "name", name);
    if (tz) cJSON_AddStringToObject(cfg, "tz", tz);
    char err[96];
    if (lc_config_apply_json(cfg, err, sizeof(err)) == ESP_OK) {
        lc_config_save();
        setenv("TZ", g_cfg.tz, 1);
        tzset();
    }
    cJSON_Delete(cfg);
    const cJSON *ep = cJSON_GetObjectItem(j, "epoch");
    if (cJSON_IsNumber(ep) && !lc_time_valid() && ep->valuedouble > 1704067200) {
        struct timeval tv = {.tv_sec = (time_t)ep->valuedouble};
        settimeofday(&tv, NULL);
        lc_time_set_valid();
    }
    const char *ssid = lc_json_str(j, "ssid"), *wpass = lc_json_str(j, "wifi_pass");
    if (ssid && ssid[0] && strlen(ssid) <= 32 && (!wpass || strlen(wpass) <= 64)) lc_wifi_connect(ssid, wpass);
    lc_audit(LC_AUD_SEC, user, ip, "initial setup completed, administrator created");
    cJSON_Delete(j);
    return lc_http_ok(req);
}

static esp_err_t h_login(httpd_req_t *req)
{
    char ip[40];
    lc_http_client_ip(req, ip, sizeof(ip));
    if (!lc_http_host_ok(req)) return lc_http_error(req, 421, "unexpected Host header");
    cJSON *j = lc_http_read_json(req, 512);
    if (!j) return ESP_OK;
    char token[LC_TOKEN_HEX + 1];
    lc_session_info_t s;
    int retry = 0;
    lc_login_result_t r = lc_auth_login(lc_json_str(j, "user"), lc_json_str(j, "pass"), ip, token, &s, &retry);
    cJSON_Delete(j);
    if (r == LC_LOGIN_LOCKED) {
        char ra[12], msg[80];
        snprintf(ra, sizeof(ra), "%d", retry);
        snprintf(msg, sizeof(msg), "too many attempts, try again in %d s", retry);
        httpd_resp_set_hdr(req, "Retry-After", ra);
        return lc_http_error(req, 429, msg);
    }
    if (r != LC_LOGIN_OK) return lc_http_error(req, 401, "invalid username or password");
    char cookie[160];
    snprintf(cookie, sizeof(cookie), "__Host-lcsid=%s; Path=/; Secure; HttpOnly; SameSite=Strict", token);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "user", s.user);
    cJSON_AddStringToObject(o, "role", role_name(s.role));
    cJSON_AddStringToObject(o, "csrf", s.csrf);
    cJSON_AddBoolToObject(o, "must_change", s.must_change);
    esp_err_t e = lc_http_json(req, 200, o);
    memset(token, 0, sizeof(token));
    memset(cookie, 0, sizeof(cookie));
    return e;
}

static esp_err_t h_logout(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, true, &c)) return ESP_OK;
    lc_session_logout(c.token);
    lc_audit(LC_AUD_INFO, c.s.user, c.ip, "logout");
    httpd_resp_set_hdr(req, "Set-Cookie", "__Host-lcsid=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0");
    return lc_http_ok(req);
}

static esp_err_t h_me(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, true, &c)) return ESP_OK;
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "user", c.s.user);
    cJSON_AddStringToObject(o, "role", role_name(c.s.role));
    cJSON_AddStringToObject(o, "csrf", c.s.csrf);
    cJSON_AddBoolToObject(o, "must_change", c.s.must_change);
    return lc_http_json(req, 200, o);
}

static esp_err_t h_password(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, true, &c)) return ESP_OK;
    cJSON *j = lc_http_read_json(req, 512);
    if (!j) return ESP_OK;
    const char *old = lc_json_str(j, "old"), *nw = lc_json_str(j, "new");
    if (!confirm_password(req, &c, old)) { cJSON_Delete(j); return ESP_OK; }
    if (old && nw && strcmp(old, nw) == 0) { cJSON_Delete(j); return lc_http_error(req, 400, "new password must differ"); }
    const char *why;
    esp_err_t e = lc_auth_set_password(c.s.user, nw, false, &why);
    cJSON_Delete(j);
    if (e != ESP_OK) return lc_http_error(req, 400, why ? why : "failed");
    lc_session_kill_user(c.s.user, c.token);
    lc_audit(LC_AUD_SEC, c.s.user, c.ip, "password changed");
    return lc_http_ok(req);
}

/* ---------------------------------------------------------------- status */
static esp_err_t h_status(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "name", g_cfg.name);
    cJSON_AddStringToObject(o, "fw", lc_ota_running_version());
    cJSON_AddNumberToObject(o, "uptime", (double)(esp_timer_get_time() / 1000000));
    cJSON_AddNumberToObject(o, "time", (double)time(NULL));
    cJSON_AddBoolToObject(o, "time_valid", lc_time_valid());
    cJSON_AddBoolToObject(o, "privacy", g_cfg.privacy);
    cJSON_AddNumberToObject(o, "rec_mode", g_cfg.rec_mode);
    cJSON_AddBoolToObject(o, "motion_en", g_cfg.motion_en);
    cJSON_AddItemToObject(o, "camera", lc_camera_status_json());
    cJSON_AddItemToObject(o, "motion", lc_motion_status_json());
    cJSON_AddItemToObject(o, "rec", lc_recorder_status_json());
    cJSON_AddItemToObject(o, "storage", lc_storage_status_json());
    if (c.s.role == LC_ROLE_ADMIN) {
        cJSON_AddItemToObject(o, "wifi", lc_wifi_status_json());
        cJSON_AddNumberToObject(o, "heap_internal", heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
        cJSON_AddNumberToObject(o, "heap_psram", heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    }
    return lc_http_json(req, 200, o);
}

static esp_err_t h_sysinfo(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    cJSON *o = cJSON_CreateObject();
    const esp_app_desc_t *d = esp_app_get_description();
    esp_chip_info_t ci;
    esp_chip_info(&ci);
    char b[64];
    cJSON_AddStringToObject(o, "fw", d->version);
    snprintf(b, sizeof(b), "%s %s", d->date, d->time);
    cJSON_AddStringToObject(o, "build", b);
    cJSON_AddStringToObject(o, "idf", esp_get_idf_version());
    snprintf(b, sizeof(b), "ESP32-S3 rev %d.%d, %d cores", ci.revision / 100, ci.revision % 100, ci.cores);
    cJSON_AddStringToObject(o, "chip", b);
    cJSON_AddStringToObject(o, "partition", esp_ota_get_running_partition()->label);
    cJSON_AddBoolToObject(o, "ota_pending_verify", lc_ota_pending_verify());
    cJSON_AddNumberToObject(o, "reset_reason", esp_reset_reason());
    cJSON_AddNumberToObject(o, "uptime", (double)(esp_timer_get_time() / 1000000));
    cJSON_AddNumberToObject(o, "heap_internal", heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
    cJSON_AddNumberToObject(o, "heap_internal_min", heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL));
    cJSON_AddNumberToObject(o, "heap_psram", heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    cJSON_AddNumberToObject(o, "sessions", lc_session_count());
    cJSON_AddStringToObject(o, "tls_fingerprint", lc_tls_fingerprint());
    float t = 0;
    if (s_temp && temperature_sensor_get_celsius(s_temp, &t) == ESP_OK) cJSON_AddNumberToObject(o, "temp_c", (int)(t * 10) / 10.0);
    cJSON_AddItemToObject(o, "wifi", lc_wifi_status_json());
    return lc_http_json(req, 200, o);
}

/* ---------------------------------------------------------------- config */
static esp_err_t h_config_get(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    return lc_http_json(req, 200, lc_config_to_json(false));
}

static esp_err_t h_config_set(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    cJSON *j = lc_http_read_json(req, 4096);
    if (!j) return ESP_OK;
    /* "_preview": true -> apply image settings live without saving (Settings > Video preview). */
    bool preview = cJSON_IsTrue(cJSON_GetObjectItem(j, "_preview"));
    cJSON_DeleteItemFromObject(j, "_preview");
    if (preview) {
        static const char *img_keys[] = {"framesize", "quality", "brightness", "contrast", "saturation", "wb_mode",
                                         "hmirror", "vflip", "ae_level", "gainceiling", "special_effect", "night_mode"};
        for (cJSON *it = j->child; it; it = it->next) {
            bool ok = false;
            for (size_t k = 0; k < LC_ARRAY_SIZE(img_keys); k++) if (!strcmp(it->string, img_keys[k])) ok = true;
            if (!ok) { cJSON_Delete(j); return lc_http_error(req, 400, "preview supports image settings only"); }
        }
        char perr[96];
        esp_err_t pe = lc_config_apply_json(j, perr, sizeof(perr));
        cJSON_Delete(j);
        if (pe != ESP_OK) return lc_http_error(req, 400, perr);
        lc_camera_apply_settings();
        return lc_http_ok(req);
    }
    /* Wi-Fi credentials only through /api/wifi/connect */
    cJSON_DeleteItemFromObject(j, "sta_ssid");
    cJSON_DeleteItemFromObject(j, "sta_pass");
    /* an empty secret means "keep existing" */
    const char *ws = lc_json_str(j, "webhook_secret");
    if (ws && !ws[0]) cJSON_DeleteItemFromObject(j, "webhook_secret");

    lc_config_lock();
    lc_config_t before = g_cfg;
    char err[96];
    esp_err_t e = lc_config_apply_json(j, err, sizeof(err));
    lc_config_t after = g_cfg;
    if (e == ESP_OK) lc_config_save();
    lc_config_unlock();
    cJSON_Delete(j);
    if (e != ESP_OK) return lc_http_error(req, 400, err);

    if (before.framesize != after.framesize || before.quality != after.quality ||
        before.brightness != after.brightness || before.contrast != after.contrast ||
        before.saturation != after.saturation || before.wb_mode != after.wb_mode ||
        before.hmirror != after.hmirror || before.vflip != after.vflip || before.ae_level != after.ae_level ||
        before.gainceiling != after.gainceiling || before.special_effect != after.special_effect ||
        before.night_mode != after.night_mode)
        lc_camera_apply_settings();
    if (strcmp(before.tz, after.tz)) { setenv("TZ", after.tz, 1); tzset(); }
    if (strcmp(before.hostname, after.hostname) || strcmp(before.name, after.name)) lc_wifi_apply_hostname();
    if (strcmp(before.ntp, after.ntp)) lc_wifi_restart_sntp();
    if (before.privacy != after.privacy)
        lc_audit(LC_AUD_INFO, c.s.user, c.ip, "privacy mode %s", after.privacy ? "ON" : "OFF");
    if (before.status_led != after.status_led) lc_led_apply();
    lc_audit(LC_AUD_INFO, c.s.user, c.ip, "settings changed");
    memset(&before, 0, sizeof(before));
    memset(&after, 0, sizeof(after));
    return lc_http_json(req, 200, lc_config_to_json(false));
}

static esp_err_t h_privacy(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    cJSON *j = lc_http_read_json(req, 128);
    if (!j) return ESP_OK;
    const cJSON *on = cJSON_GetObjectItem(j, "on");
    if (!cJSON_IsBool(on)) { cJSON_Delete(j); return lc_http_error(req, 400, "on must be boolean"); }
    lc_config_lock();
    g_cfg.privacy = cJSON_IsTrue(on);
    lc_config_save();
    lc_config_unlock();
    lc_audit(LC_AUD_INFO, c.s.user, c.ip, "privacy mode %s", g_cfg.privacy ? "ON" : "OFF");
    cJSON_Delete(j);
    return lc_http_ok(req);
}

static esp_err_t h_time(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    cJSON *j = lc_http_read_json(req, 128);
    if (!j) return ESP_OK;
    const cJSON *ep = cJSON_GetObjectItem(j, "epoch");
    bool force = cJSON_IsTrue(cJSON_GetObjectItem(j, "force"));
    if (!cJSON_IsNumber(ep) || ep->valuedouble < 1704067200 || ep->valuedouble > 4102444800) {
        cJSON_Delete(j);
        return lc_http_error(req, 400, "invalid epoch");
    }
    if (lc_time_valid() && lc_wifi_sta_connected() && !force) {
        cJSON_Delete(j);
        return lc_http_error(req, 409, "time already synchronised via NTP");
    }
    struct timeval tv = {.tv_sec = (time_t)ep->valuedouble};
    settimeofday(&tv, NULL);
    lc_time_set_valid();
    lc_audit(LC_AUD_INFO, c.s.user, c.ip, "clock set from browser");
    cJSON_Delete(j);
    return lc_http_ok(req);
}

/* ------------------------------------------------------------ live video */
/* One multipart part = one write: avoids Nagle/delayed-ACK stalls with many small TLS records. */
typedef struct {
    uint8_t *buf;
    size_t cap;
} part_buf_t;

static esp_err_t send_part(httpd_req_t *req, part_buf_t *pb, const uint8_t *jpg, size_t len)
{
    char hdr[96];
    int n = snprintf(hdr, sizeof(hdr), "\r\n--lcframe\r\nContent-Type: image/jpeg\r\nContent-Length: %u\r\n\r\n", (unsigned)len);
    if (pb->cap < len + n) {
        heap_caps_free(pb->buf);
        pb->cap = len + n + 16384;
        pb->buf = heap_caps_malloc(pb->cap, MALLOC_CAP_SPIRAM);
        if (!pb->buf) { pb->cap = 0; return ESP_ERR_NO_MEM; }
    }
    memcpy(pb->buf, hdr, n);
    memcpy(pb->buf + n, jpg, len);
    return httpd_resp_send_chunk(req, (const char *)pb->buf, n + len);
}

static void stream_socket_tune(httpd_req_t *req)
{
    int fd = httpd_req_to_sockfd(req);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static esp_err_t stream_worker(httpd_req_t *req, const lc_auth_ctx_t *ctx)
{
    httpd_resp_set_type(req, "multipart/x-mixed-replace; boundary=lcframe");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    stream_socket_tune(req);
    part_buf_t pb = {0};
    uint32_t seq = 0;
    int64_t last_check = esp_timer_get_time();
    int64_t next = 0;
    for (;;) {
        int64_t now = esp_timer_get_time();
        if (now - last_check > 5000000) {
            last_check = now;
            if (!lc_session_check(ctx->token, NULL)) break; /* logged out / expired */
        }
        if (g_cfg.privacy) break;
        lc_frame_t *f = lc_frame_get(seq, 3000);
        if (!f) break;
        seq = f->seq;
        esp_err_t e = send_part(req, &pb, f->data, f->len);
        lc_frame_release(f);
        if (e != ESP_OK) break;
        int fps = g_cfg.stream_fps > 0 ? g_cfg.stream_fps : 10;
        next = (next ? next : now) + 1000000 / fps;
        int64_t wait = next - esp_timer_get_time();
        if (wait > 0) vTaskDelay(pdMS_TO_TICKS(wait / 1000) ?: 1);
        else next = esp_timer_get_time();
    }
    httpd_resp_send_chunk(req, NULL, 0);
    heap_caps_free(pb.buf);
    return ESP_OK;
}

static esp_err_t h_stream(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    if (!lc_camera_ready()) return lc_http_error(req, 503, "camera not available");
    if (g_cfg.privacy) return lc_http_error(req, 423, "privacy mode is on");
    return lc_http_go_async(req, &c, stream_worker);
}

static esp_err_t h_snapshot(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    if (g_cfg.privacy) return lc_http_error(req, 423, "privacy mode is on");
    lc_frame_t *f = lc_frame_get(0, 1500);
    if (!f) return lc_http_error(req, 503, "no frame available");
    httpd_resp_set_type(req, "image/jpeg");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    lc_http_sec_headers(req);
    char dl[8];
    char cd[80];
    if (lc_http_query(req, "dl", dl, sizeof(dl))) {
        char day[9], hms[7];
        lc_time_day_str(day);
        lc_time_hms_str(hms);
        snprintf(cd, sizeof(cd), "attachment; filename=\"lukecam_%s_%s.jpg\"", day, hms);
        httpd_resp_set_hdr(req, "Content-Disposition", cd);
    }
    esp_err_t e = httpd_resp_send(req, (const char *)f->data, f->len);
    lc_frame_release(f);
    return e;
}

static esp_err_t h_snapshot_save(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    if (!lc_storage_ready()) return lc_http_error(req, 503, "no memory card");
    char t[48];
    snprintf(t, sizeof(t), "snapshot by %s", c.s.user);
    lc_events_post(LC_EVT_SNAPSHOT, 0, t);
    return lc_http_ok(req);
}

/* -------------------------------------------------------------- events */
static esp_err_t h_events(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    char day[12] = "", lim[8] = "";
    int limit = 200;
    if (lc_http_query(req, "limit", lim, sizeof(lim))) { limit = atoi(lim); if (limit < 1 || limit > 1000) limit = 200; }
    bool has_day = lc_http_query(req, "day", day, sizeof(day));
    if (has_day && !lc_valid_day(day)) return lc_http_error(req, 400, "invalid day");
    return lc_http_json(req, 200, lc_events_json(has_day ? day : NULL, limit));
}

static esp_err_t h_event_days(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    return lc_http_json(req, 200, lc_storage_list_days(LC_DIR_EVT));
}

static esp_err_t send_file(httpd_req_t *req, const char *path, const char *type, const char *dlname)
{
    FILE *f = fopen(path, "rb");
    if (!f) return lc_http_error(req, 404, "file not found");
    httpd_resp_set_type(req, type);
    httpd_resp_set_hdr(req, "Cache-Control", "private, max-age=3600");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    char cd[96];
    if (dlname) {
        snprintf(cd, sizeof(cd), "attachment; filename=\"%s\"", dlname);
        httpd_resp_set_hdr(req, "Content-Disposition", cd);
    }
    size_t bsz = 16384;
    char *buf = heap_caps_malloc(bsz, MALLOC_CAP_INTERNAL | MALLOC_CAP_DMA);
    if (!buf) buf = heap_caps_malloc(bsz, MALLOC_CAP_SPIRAM);
    if (!buf) { fclose(f); return lc_http_error(req, 500, "out of memory"); }
    size_t n;
    esp_err_t e = ESP_OK;
    while ((n = fread(buf, 1, bsz, f)) > 0) {
        if ((e = httpd_resp_send_chunk(req, buf, n)) != ESP_OK) break;
    }
    fclose(f);
    free(buf);
    if (e == ESP_OK) httpd_resp_send_chunk(req, NULL, 0);
    return e;
}

static esp_err_t h_event_snap(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    char day[12], f[52], path[96];
    if (!lc_http_query(req, "day", day, sizeof(day)) || !lc_valid_day(day) || !lc_http_query(req, "f", f, sizeof(f)) ||
        !lc_valid_fname(f) || !strstr(f, ".jpg"))
        return lc_http_error(req, 400, "invalid parameters");
    snprintf(path, sizeof(path), LC_DIR_EVT "/%s/%s", day, f);
    return send_file(req, path, "image/jpeg", NULL);
}

/* ---------------------------------------------------------- recordings */
static esp_err_t h_rec_days(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    return lc_http_json(req, 200, lc_storage_list_days(LC_DIR_REC));
}

static esp_err_t h_rec_list(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    char day[12];
    if (!lc_http_query(req, "day", day, sizeof(day)) || !lc_valid_day(day)) return lc_http_error(req, 400, "invalid day");
    return lc_http_json(req, 200, lc_recorder_list(day));
}

static bool rec_path(httpd_req_t *req, char *path, size_t len, char *fname, size_t flen)
{
    char day[12];
    if (!lc_http_query(req, "day", day, sizeof(day)) || !lc_valid_day(day)) return false;
    if (!lc_http_query(req, "f", fname, flen) || !lc_recorder_valid_name(fname)) return false;
    snprintf(path, len, LC_DIR_REC "/%s/%s", day, fname);
    return true;
}

static esp_err_t download_worker(httpd_req_t *req, const lc_auth_ctx_t *ctx)
{
    char path[96], f[52], dl[80], day[12] = "";
    if (!rec_path(req, path, sizeof(path), f, sizeof(f))) return lc_http_error(req, 400, "invalid parameters");
    lc_http_query(req, "day", day, sizeof(day));
    snprintf(dl, sizeof(dl), "lukecam_%s_%s", day, f);
    return send_file(req, path, "video/x-msvideo", dl);
}

static esp_err_t h_rec_download(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    char path[96], f[52];
    if (!rec_path(req, path, sizeof(path), f, sizeof(f))) return lc_http_error(req, 400, "invalid parameters");
    lc_audit(LC_AUD_INFO, c.s.user, c.ip, "download %s", f);
    return lc_http_go_async(req, &c, download_worker);
}

static esp_err_t play_worker(httpd_req_t *req, const lc_auth_ctx_t *ctx)
{
    char path[96], f[52], q[12];
    if (!rec_path(req, path, sizeof(path), f, sizeof(f))) return lc_http_error(req, 400, "invalid parameters");
    int start_s = 0, speed = 1;
    if (lc_http_query(req, "t", q, sizeof(q))) start_s = atoi(q);
    if (lc_http_query(req, "speed", q, sizeof(q))) speed = atoi(q);
    if (speed < 1 || speed > 8) speed = 1;
    if (start_s < 0) start_s = 0;
    lc_avi_reader_t r;
    if (lc_avi_reader_open(&r, path) != ESP_OK) return lc_http_error(req, 404, "recording not readable");
    uint32_t maxf = 0;
    for (uint32_t i = 0; i < r.frames; i++) if (r.idx[i * 2 + 1] > maxf) maxf = r.idx[i * 2 + 1];
    if (maxf > 1024 * 1024) maxf = 1024 * 1024;
    uint8_t *buf = heap_caps_malloc(maxf ? maxf : 1, MALLOC_CAP_SPIRAM);
    if (!buf) { lc_avi_reader_close(&r); return lc_http_error(req, 500, "out of memory"); }
    httpd_resp_set_type(req, "multipart/x-mixed-replace; boundary=lcframe");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    stream_socket_tune(req);
    part_buf_t pb = {0};
    uint32_t i = (uint32_t)((uint64_t)start_s * 1000000 / r.usec_per_frame);
    int64_t t0 = esp_timer_get_time();
    uint32_t first = i;
    int64_t last_check = t0;
    for (; i < r.frames; i++) {
        int len = lc_avi_reader_frame(&r, i, buf, maxf);
        if (len <= 0) continue;
        if (send_part(req, &pb, buf, len) != ESP_OK) break;
        int64_t due = t0 + (int64_t)(i + 1 - first) * r.usec_per_frame / speed;
        int64_t now = esp_timer_get_time();
        if (due > now) vTaskDelay(pdMS_TO_TICKS((due - now) / 1000) ?: 1);
        if (now - last_check > 5000000) {
            last_check = now;
            if (!lc_session_check(ctx->token, NULL)) break;
        }
    }
    httpd_resp_send_chunk(req, NULL, 0);
    free(buf);
    heap_caps_free(pb.buf);
    lc_avi_reader_close(&r);
    return ESP_OK;
}

static esp_err_t h_rec_play(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    char path[96], f[52];
    if (!rec_path(req, path, sizeof(path), f, sizeof(f))) return lc_http_error(req, 400, "invalid parameters");
    return lc_http_go_async(req, &c, play_worker);
}

static esp_err_t h_rec_delete(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    cJSON *j = lc_http_read_json(req, 256);
    if (!j) return ESP_OK;
    const char *day = lc_json_str(j, "day"), *f = lc_json_str(j, "file");
    if (!lc_valid_day(day) || !lc_recorder_valid_name(f)) { cJSON_Delete(j); return lc_http_error(req, 400, "invalid parameters"); }
    char path[96];
    snprintf(path, sizeof(path), LC_DIR_REC "/%s/%s", day, f);
    int r = unlink(path);
    lc_audit(LC_AUD_INFO, c.s.user, c.ip, "deleted recording %s/%s", day, f);
    cJSON_Delete(j);
    return r == 0 ? lc_http_ok(req) : lc_http_error(req, 404, "file not found");
}

static esp_err_t h_rec_manual(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    cJSON *j = lc_http_read_json(req, 128);
    if (!j) return ESP_OK;
    const cJSON *on = cJSON_GetObjectItem(j, "on");
    if (!cJSON_IsBool(on)) { cJSON_Delete(j); return lc_http_error(req, 400, "on must be boolean"); }
    if (cJSON_IsTrue(on) && !lc_storage_ready()) { cJSON_Delete(j); return lc_http_error(req, 503, "no memory card"); }
    lc_recorder_manual(cJSON_IsTrue(on));
    lc_audit(LC_AUD_INFO, c.s.user, c.ip, "manual recording %s", cJSON_IsTrue(on) ? "started" : "stopped");
    cJSON_Delete(j);
    return lc_http_ok(req);
}

/* ---------------------------------------------------------------- storage */
static esp_err_t h_storage(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_VIEWER, false, &c)) return ESP_OK;
    return lc_http_json(req, 200, lc_storage_status_json());
}

static esp_err_t h_storage_format(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    cJSON *j = lc_http_read_json(req, 256);
    if (!j) return ESP_OK;
    bool ok = confirm_password(req, &c, lc_json_str(j, "confirm"));
    cJSON_Delete(j);
    if (!ok) return ESP_OK;
    if (!lc_storage_ready()) return lc_http_error(req, 503, "no memory card");
    lc_recorder_suspend(true);
    esp_err_t e = lc_storage_format();
    lc_recorder_suspend(false);
    lc_audit(LC_AUD_WARN, c.s.user, c.ip, "memory card formatted (%s)", esp_err_to_name(e));
    return e == ESP_OK ? lc_http_ok(req) : lc_http_error(req, 500, "format failed");
}

/* ------------------------------------------------------------------- wifi */
static esp_err_t h_wifi_scan(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    return lc_http_json(req, 200, lc_wifi_scan_json());
}

static esp_err_t h_wifi_connect(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    cJSON *j = lc_http_read_json(req, 256);
    if (!j) return ESP_OK;
    const char *ssid = lc_json_str(j, "ssid"), *pass = lc_json_str(j, "pass");
    if (!ssid || !ssid[0] || strlen(ssid) > 32 || (pass && strlen(pass) > 64) || (pass && pass[0] && strlen(pass) < 8)) {
        cJSON_Delete(j);
        return lc_http_error(req, 400, "invalid SSID or password (8-64 chars)");
    }
    lc_audit(LC_AUD_INFO, c.s.user, c.ip, "Wi-Fi network set to %.32s", ssid);
    lc_wifi_connect(ssid, pass);
    cJSON_Delete(j);
    return lc_http_ok(req);
}

/* ------------------------------------------------------------------ users */
static esp_err_t h_users(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    return lc_http_json(req, 200, lc_auth_users_json());
}

static esp_err_t h_users_post(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    cJSON *j = lc_http_read_json(req, 512);
    if (!j) return ESP_OK;
    if (!confirm_password(req, &c, lc_json_str(j, "confirm"))) { cJSON_Delete(j); return ESP_OK; }
    const char *action = lc_json_str(j, "action"), *user = lc_json_str(j, "user");
    const char *pass = lc_json_str(j, "pass"), *role = lc_json_str(j, "role");
    const char *why = "invalid request";
    esp_err_t e = ESP_ERR_INVALID_ARG;
    if (action && user) {
        if (!strcmp(action, "add")) {
            lc_role_t r = role && !strcmp(role, "admin") ? LC_ROLE_ADMIN : LC_ROLE_VIEWER;
            e = lc_auth_add_user(user, pass, r, true, &why);
            if (e == ESP_OK) lc_audit(LC_AUD_SEC, c.s.user, c.ip, "user %s added (%s)", user, role_name(r));
        } else if (!strcmp(action, "delete")) {
            if (!strcmp(user, c.s.user)) why = "you cannot delete your own account";
            else {
                e = lc_auth_delete_user(user, &why);
                if (e == ESP_OK) lc_audit(LC_AUD_SEC, c.s.user, c.ip, "user %s deleted", user);
            }
        } else if (!strcmp(action, "reset")) {
            e = lc_auth_set_password(user, pass, true, &why);
            if (e == ESP_OK) {
                lc_session_kill_user(user, NULL);
                lc_audit(LC_AUD_SEC, c.s.user, c.ip, "password of %s reset", user);
            }
        }
    }
    cJSON_Delete(j);
    if (e != ESP_OK) return lc_http_error(req, 400, why ? why : "failed");
    return lc_http_json(req, 200, lc_auth_users_json());
}

/* ----------------------------------------------------------------- system */
static esp_err_t h_audit(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    return lc_http_json(req, 200, lc_audit_to_json());
}

static esp_err_t h_reboot(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    lc_audit(LC_AUD_WARN, c.s.user, c.ip, "reboot requested");
    schedule_restart();
    return lc_http_ok(req);
}

static esp_err_t h_factory_reset(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    cJSON *j = lc_http_read_json(req, 256);
    if (!j) return ESP_OK;
    bool ok = confirm_password(req, &c, lc_json_str(j, "confirm"));
    cJSON_Delete(j);
    if (!ok) return ESP_OK;
    lc_audit(LC_AUD_SEC, c.s.user, c.ip, "FACTORY RESET");
    lc_audit_flush();
    extern void lc_factory_reset_now(void);
    lc_http_ok(req);
    lc_factory_reset_now();
    return ESP_OK;
}

static esp_err_t h_regen_cert(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    cJSON *j = lc_http_read_json(req, 256);
    if (!j) return ESP_OK;
    bool ok = confirm_password(req, &c, lc_json_str(j, "confirm"));
    cJSON_Delete(j);
    if (!ok) return ESP_OK;
    lc_tls_reset();
    lc_audit(LC_AUD_SEC, c.s.user, c.ip, "TLS certificate regenerated");
    schedule_restart();
    return lc_http_ok(req);
}

static esp_err_t h_ota(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    char pw[200] = "";
    if (httpd_req_get_hdr_value_str(req, "X-Confirm", pw, sizeof(pw)) != ESP_OK) {
        return lc_http_error(req, 403, "password confirmation required");
    }
    url_decode(pw);
    bool ok = confirm_password(req, &c, pw);
    memset(pw, 0, sizeof(pw));
    if (!ok) return ESP_OK;
    lc_audit(LC_AUD_SEC, c.s.user, c.ip, "firmware upload started (%u bytes)", (unsigned)req->content_len);
    lc_recorder_suspend(true);
    char msg[128];
    esp_err_t e = lc_ota_handle_upload(req, msg, sizeof(msg));
    lc_audit(e == ESP_OK ? LC_AUD_SEC : LC_AUD_WARN, c.s.user, c.ip, "firmware update: %s", msg);
    if (e != ESP_OK) {
        lc_recorder_suspend(false);
        return lc_http_error(req, 400, msg);
    }
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "ok", true);
    cJSON_AddStringToObject(o, "message", msg);
    lc_http_json(req, 200, o);
    schedule_restart();
    return ESP_OK;
}

static esp_err_t h_notify_test(httpd_req_t *req)
{
    lc_auth_ctx_t c;
    if (!lc_http_auth(req, LC_ROLE_ADMIN, false, &c)) return ESP_OK;
    int st = lc_webhook_test();
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "status", st);
    cJSON_AddBoolToObject(o, "ok", st >= 200 && st < 300);
    return lc_http_json(req, 200, o);
}

/* ------------------------------------------------------------- register */
void lc_api_register(httpd_handle_t h)
{
    temperature_sensor_config_t tc = TEMPERATURE_SENSOR_CONFIG_DEFAULT(-10, 80);
    if (temperature_sensor_install(&tc, &s_temp) == ESP_OK) temperature_sensor_enable(s_temp);

    static const httpd_uri_t routes[] = {
        {"/api/setup/state", HTTP_GET, h_setup_state, NULL},
        {"/api/setup", HTTP_POST, h_setup, NULL},
        {"/api/auth/login", HTTP_POST, h_login, NULL},
        {"/api/auth/logout", HTTP_POST, h_logout, NULL},
        {"/api/auth/me", HTTP_GET, h_me, NULL},
        {"/api/auth/password", HTTP_POST, h_password, NULL},
        {"/api/status", HTTP_GET, h_status, NULL},
        {"/api/system/info", HTTP_GET, h_sysinfo, NULL},
        {"/api/config", HTTP_GET, h_config_get, NULL},
        {"/api/config", HTTP_POST, h_config_set, NULL},
        {"/api/privacy", HTTP_POST, h_privacy, NULL},
        {"/api/time", HTTP_POST, h_time, NULL},
        {"/api/stream", HTTP_GET, h_stream, NULL},
        {"/api/snapshot", HTTP_GET, h_snapshot, NULL},
        {"/api/snapshot/save", HTTP_POST, h_snapshot_save, NULL},
        {"/api/events", HTTP_GET, h_events, NULL},
        {"/api/events/days", HTTP_GET, h_event_days, NULL},
        {"/api/events/snap", HTTP_GET, h_event_snap, NULL},
        {"/api/rec/days", HTTP_GET, h_rec_days, NULL},
        {"/api/rec/list", HTTP_GET, h_rec_list, NULL},
        {"/api/rec/play", HTTP_GET, h_rec_play, NULL},
        {"/api/rec/download", HTTP_GET, h_rec_download, NULL},
        {"/api/rec/delete", HTTP_POST, h_rec_delete, NULL},
        {"/api/rec/manual", HTTP_POST, h_rec_manual, NULL},
        {"/api/storage", HTTP_GET, h_storage, NULL},
        {"/api/storage/format", HTTP_POST, h_storage_format, NULL},
        {"/api/wifi/scan", HTTP_GET, h_wifi_scan, NULL},
        {"/api/wifi/connect", HTTP_POST, h_wifi_connect, NULL},
        {"/api/users", HTTP_GET, h_users, NULL},
        {"/api/users", HTTP_POST, h_users_post, NULL},
        {"/api/audit", HTTP_GET, h_audit, NULL},
        {"/api/system/reboot", HTTP_POST, h_reboot, NULL},
        {"/api/system/factory_reset", HTTP_POST, h_factory_reset, NULL},
        {"/api/system/regen_cert", HTTP_POST, h_regen_cert, NULL},
        {"/api/system/ota", HTTP_POST, h_ota, NULL},
        {"/api/notify/test", HTTP_POST, h_notify_test, NULL},
    };
    for (size_t i = 0; i < LC_ARRAY_SIZE(routes); i++) {
        if (httpd_register_uri_handler(h, &routes[i]) != ESP_OK) ESP_LOGE(TAG, "route %s failed", routes[i].uri);
    }
}
