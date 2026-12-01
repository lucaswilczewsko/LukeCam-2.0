#include "lc_http.h"
#include "lc_tls.h"
#include "lc_config.h"
#include "lc_audit.h"
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <strings.h>
#include "esp_https_server.h"
#include "freertos/queue.h"
#include "lwip/sockets.h"

static const char *TAG = "http";

#define ASYNC_WORKERS 4
#define BODY_MAX_DEFAULT 4096

static httpd_handle_t s_https, s_http;
static QueueHandle_t s_jobs;
static SemaphoreHandle_t s_workers_free;

typedef struct {
    httpd_req_t *req;
    lc_async_fn_t fn;
    lc_auth_ctx_t ctx;
} job_t;

/* ---------------- embedded web app ---------------- */
#define ASSET(sym) \
    extern const uint8_t sym##_start[] asm("_binary_" #sym "_start"); \
    extern const uint8_t sym##_end[] asm("_binary_" #sym "_end");
ASSET(index_html_gz)
ASSET(app_js_gz)
ASSET(app_css_gz)
ASSET(favicon_svg_gz)

typedef struct {
    const char *uri;
    const char *type;
    const uint8_t *start, *end;
} asset_t;

static const asset_t s_assets[] = {
    {"/", "text/html; charset=utf-8", index_html_gz_start, index_html_gz_end},
    {"/app.js", "application/javascript", app_js_gz_start, app_js_gz_end},
    {"/app.css", "text/css", app_css_gz_start, app_css_gz_end},
    {"/favicon.svg", "image/svg+xml", favicon_svg_gz_start, favicon_svg_gz_end},
};

/* ---------------- helpers ---------------- */
void lc_http_sec_headers(httpd_req_t *req)
{
    httpd_resp_set_hdr(req, "Content-Security-Policy",
                       "default-src 'self'; img-src 'self' blob: data:; style-src 'self'; script-src 'self'; "
                       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'");
    httpd_resp_set_hdr(req, "X-Frame-Options", "DENY");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    httpd_resp_set_hdr(req, "Referrer-Policy", "no-referrer");
    httpd_resp_set_hdr(req, "Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
    httpd_resp_set_hdr(req, "Cross-Origin-Opener-Policy", "same-origin");
    httpd_resp_set_hdr(req, "Cross-Origin-Resource-Policy", "same-origin");
    httpd_resp_set_hdr(req, "Strict-Transport-Security", "max-age=31536000");
}

void lc_http_client_ip(httpd_req_t *req, char *out, size_t len)
{
    out[0] = 0;
    int fd = httpd_req_to_sockfd(req);
    struct sockaddr_in6 a;
    socklen_t al = sizeof(a);
    if (getpeername(fd, (struct sockaddr *)&a, &al) != 0) return;
    if (a.sin6_family == AF_INET) {
        inet_ntop(AF_INET, &((struct sockaddr_in *)&a)->sin_addr, out, len);
    } else {
        inet_ntop(AF_INET6, &a.sin6_addr, out, len);
        if (strncmp(out, "::FFFF:", 7) == 0 || strncmp(out, "::ffff:", 7) == 0) memmove(out, out + 7, strlen(out + 7) + 1);
    }
}

static const char *status_str(int s)
{
    switch (s) {
    case 200: return "200 OK";
    case 201: return "201 Created";
    case 400: return "400 Bad Request";
    case 401: return "401 Unauthorized";
    case 403: return "403 Forbidden";
    case 404: return "404 Not Found";
    case 409: return "409 Conflict";
    case 413: return "413 Payload Too Large";
    case 421: return "421 Misdirected Request";
    case 423: return "423 Locked";
    case 429: return "429 Too Many Requests";
    case 503: return "503 Service Unavailable";
    default: return "500 Internal Server Error";
    }
}

esp_err_t lc_http_json(httpd_req_t *req, int status, cJSON *j)
{
    char *txt = cJSON_PrintUnformatted(j);
    cJSON_Delete(j);
    httpd_resp_set_status(req, status_str(status));
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    lc_http_sec_headers(req);
    esp_err_t e = httpd_resp_send(req, txt ? txt : "{}", HTTPD_RESP_USE_STRLEN);
    cJSON_free(txt);
    return e;
}

esp_err_t lc_http_error(httpd_req_t *req, int status, const char *msg)
{
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "error", msg);
    return lc_http_json(req, status, j);
}

esp_err_t lc_http_ok(httpd_req_t *req)
{
    cJSON *j = cJSON_CreateObject();
    cJSON_AddBoolToObject(j, "ok", true);
    return lc_http_json(req, 200, j);
}

const char *lc_json_str(const cJSON *j, const char *key)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(j, key);
    return cJSON_IsString(v) ? v->valuestring : NULL;
}

cJSON *lc_http_read_json(httpd_req_t *req, size_t max)
{
    if (max == 0) max = BODY_MAX_DEFAULT;
    if (req->content_len == 0) { lc_http_error(req, 400, "empty body"); return NULL; }
    if (req->content_len > max) { lc_http_error(req, 413, "body too large"); return NULL; }
    char ct[48] = "";
    httpd_req_get_hdr_value_str(req, "Content-Type", ct, sizeof(ct));
    if (strncasecmp(ct, "application/json", 16) != 0) { lc_http_error(req, 400, "Content-Type must be application/json"); return NULL; }
    char *buf = malloc(req->content_len + 1);
    if (!buf) { lc_http_error(req, 500, "out of memory"); return NULL; }
    size_t got = 0;
    while (got < req->content_len) {
        int r = httpd_req_recv(req, buf + got, req->content_len - got);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
        if (r <= 0) { free(buf); return NULL; }
        got += r;
    }
    buf[got] = 0;
    cJSON *j = cJSON_ParseWithLength(buf, got);
    memset(buf, 0, got);
    free(buf);
    if (!j || !cJSON_IsObject(j)) { cJSON_Delete(j); lc_http_error(req, 400, "invalid JSON"); return NULL; }
    return j;
}

bool lc_http_query(httpd_req_t *req, const char *key, char *out, size_t len)
{
    char q[256];
    if (httpd_req_get_url_query_len(req) >= sizeof(q)) return false;
    if (httpd_req_get_url_query_str(req, q, sizeof(q)) != ESP_OK) return false;
    return httpd_query_key_value(q, key, out, len) == ESP_OK;
}

static bool get_cookie(httpd_req_t *req, char *out, size_t len)
{
    size_t n = httpd_req_get_hdr_value_len(req, "Cookie");
    if (n == 0 || n > 1024) return false;
    char *c = malloc(n + 1);
    if (!c) return false;
    bool ok = false;
    if (httpd_req_get_hdr_value_str(req, "Cookie", c, n + 1) == ESP_OK) {
        const char *name = "__Host-lcsid=";
        for (char *p = c; (p = strstr(p, name)); p++) {
            if (p != c && p[-1] != ' ' && p[-1] != ';') continue;
            p += strlen(name);
            size_t i = 0;
            while (p[i] && p[i] != ';' && i < len - 1) { out[i] = p[i]; i++; }
            out[i] = 0;
            ok = true;
            break;
        }
    }
    free(c);
    return ok;
}

/* DNS-rebinding protection: only accept Host headers that are an IP literal or our own names. */
bool lc_http_host_ok(httpd_req_t *req)
{
    char host[96];
    if (httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host)) != ESP_OK) return false;
    if (host[0] == '[') {                     /* [v6]:port */
        char *end = strchr(host, ']');
        if (!end) return false;
        *end = 0;
        struct in6_addr a6;
        return inet_pton(AF_INET6, host + 1, &a6) == 1;
    }
    char *colon = strrchr(host, ':');
    if (colon) *colon = 0;                    /* strip port */
    struct in_addr a4;
    if (inet_pton(AF_INET, host, &a4) == 1) return true;
    char a[48], b[48];
    snprintf(a, sizeof(a), "%s", g_cfg.hostname);
    snprintf(b, sizeof(b), "%s.local", g_cfg.hostname);
    return strcasecmp(host, a) == 0 || strcasecmp(host, b) == 0;
}

bool lc_http_auth(httpd_req_t *req, lc_role_t min_role, bool allow_must_change, lc_auth_ctx_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    lc_http_client_ip(req, ctx->ip, sizeof(ctx->ip));
    if (!lc_http_host_ok(req)) { lc_http_error(req, 421, "unexpected Host header"); return false; }
    if (!get_cookie(req, ctx->token, sizeof(ctx->token)) || !lc_session_check(ctx->token, &ctx->s)) {
        lc_http_error(req, 401, "authentication required");
        return false;
    }
    if (req->method != HTTP_GET && req->method != HTTP_HEAD) {
        char csrf[LC_CSRF_HEX + 2] = "";
        if (httpd_req_get_hdr_value_str(req, "X-CSRF-Token", csrf, sizeof(csrf)) != ESP_OK ||
            strlen(csrf) != LC_CSRF_HEX || !lc_ct_equal(csrf, ctx->s.csrf, LC_CSRF_HEX)) {
            lc_audit(LC_AUD_SEC, ctx->s.user, ctx->ip, "CSRF token mismatch on %.40s", req->uri);
            lc_http_error(req, 403, "invalid CSRF token");
            return false;
        }
        /* Defence in depth: reject cross-origin requests when Origin is present. */
        char origin[128] = "", host[96] = "";
        if (httpd_req_get_hdr_value_str(req, "Origin", origin, sizeof(origin)) == ESP_OK && origin[0]) {
            httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host));
            char expect[110];
            snprintf(expect, sizeof(expect), "https://%s", host);
            if (strcasecmp(origin, expect) != 0) {
                lc_audit(LC_AUD_SEC, ctx->s.user, ctx->ip, "cross-origin request blocked");
                lc_http_error(req, 403, "cross-origin request");
                return false;
            }
        }
    }
    if (ctx->s.must_change && !allow_must_change) {
        lc_http_error(req, 403, "password change required");
        return false;
    }
    if (ctx->s.role < min_role) {
        lc_http_error(req, 403, "insufficient permissions");
        return false;
    }
    return true;
}

/* ---------------- async workers ---------------- */
static void worker_task(void *arg)
{
    job_t j;
    for (;;) {
        if (xQueueReceive(s_jobs, &j, portMAX_DELAY) != pdTRUE) continue;
        j.fn(j.req, &j.ctx);
        httpd_req_async_handler_complete(j.req);
        xSemaphoreGive(s_workers_free);
    }
}

esp_err_t lc_http_go_async(httpd_req_t *req, const lc_auth_ctx_t *ctx, lc_async_fn_t fn)
{
    if (xSemaphoreTake(s_workers_free, 0) != pdTRUE) return lc_http_error(req, 503, "too many concurrent streams");
    job_t j = {.fn = fn, .ctx = *ctx};
    if (httpd_req_async_handler_begin(req, &j.req) != ESP_OK) {
        xSemaphoreGive(s_workers_free);
        return lc_http_error(req, 500, "async start failed");
    }
    if (xQueueSend(s_jobs, &j, 0) != pdTRUE) {
        httpd_req_async_handler_complete(j.req);
        xSemaphoreGive(s_workers_free);
        return ESP_FAIL;
    }
    return ESP_OK;
}

/* ---------------- static + redirect ---------------- */
static esp_err_t asset_handler(httpd_req_t *req)
{
    const asset_t *a = req->user_ctx;
    if (!lc_http_host_ok(req)) return lc_http_error(req, 421, "unexpected Host header");
    httpd_resp_set_type(req, a->type);
    httpd_resp_set_hdr(req, "Content-Encoding", "gzip");
    httpd_resp_set_hdr(req, "Cache-Control", "no-cache");
    lc_http_sec_headers(req);
    return httpd_resp_send(req, (const char *)a->start, a->end - a->start);
}

static esp_err_t not_found(httpd_req_t *req, httpd_err_code_t err)
{
    (void)err;
    return lc_http_error(req, 404, "not found");
}

static esp_err_t redirect_handler(httpd_req_t *req)
{
    char host[96] = "";
    char loc[160];
    if (httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host)) != ESP_OK || !lc_http_host_ok(req)) {
        /* captive / unknown host: send to AP or mDNS name */
        snprintf(host, sizeof(host), "%s.local", g_cfg.hostname);
    }
    char *colon = strrchr(host, ':');
    if (host[0] != '[' && colon) *colon = 0;
    snprintf(loc, sizeof(loc), "https://%s/", host);
    httpd_resp_set_status(req, "301 Moved Permanently");
    httpd_resp_set_hdr(req, "Location", loc);
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, NULL, 0);
}

esp_err_t lc_http_start(void)
{
    s_jobs = xQueueCreate(ASYNC_WORKERS, sizeof(job_t));
    s_workers_free = xSemaphoreCreateCounting(ASYNC_WORKERS, ASYNC_WORKERS);
    for (int i = 0; i < ASYNC_WORKERS; i++) {
        char n[12];
        snprintf(n, sizeof(n), "http_w%d", i);
        LC_TASK_PSRAM(worker_task, n, 8192, NULL, 5, tskNO_AFFINITY);
    }

    httpd_ssl_config_t c = HTTPD_SSL_CONFIG_DEFAULT();
    c.servercert = (const uint8_t *)lc_tls_cert_pem();
    c.servercert_len = strlen(lc_tls_cert_pem()) + 1;
    c.prvtkey_pem = (const uint8_t *)lc_tls_key_pem();
    c.prvtkey_len = strlen(lc_tls_key_pem()) + 1;
    c.httpd.max_open_sockets = 8;
    c.httpd.max_uri_handlers = 64;
    c.httpd.max_resp_headers = 16;
    c.httpd.stack_size = 12288;
    c.httpd.lru_purge_enable = true;
    c.httpd.recv_wait_timeout = 10;
    c.httpd.send_wait_timeout = 10;
    c.httpd.uri_match_fn = httpd_uri_match_wildcard;
    c.httpd.ctrl_port = 32768;
    c.httpd.core_id = 0;
    esp_err_t e = httpd_ssl_start(&s_https, &c);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "HTTPS start failed: %s", esp_err_to_name(e));
        return e;
    }
    for (size_t i = 0; i < LC_ARRAY_SIZE(s_assets); i++) {
        httpd_uri_t u = {.uri = s_assets[i].uri, .method = HTTP_GET, .handler = asset_handler,
                         .user_ctx = (void *)&s_assets[i]};
        httpd_register_uri_handler(s_https, &u);
    }
    lc_api_register(s_https);
    httpd_register_err_handler(s_https, HTTPD_404_NOT_FOUND, not_found);

    /* Plain HTTP only redirects to HTTPS. */
    httpd_config_t hc = HTTPD_DEFAULT_CONFIG();
    hc.server_port = 80;
    hc.ctrl_port = 32769;
    hc.max_open_sockets = 2;
    hc.lru_purge_enable = true;
    hc.uri_match_fn = httpd_uri_match_wildcard;
    hc.stack_size = 4096;
    if (httpd_start(&s_http, &hc) == ESP_OK) {
        httpd_uri_t r = {.uri = "/*", .method = HTTP_GET, .handler = redirect_handler};
        httpd_register_uri_handler(s_http, &r);
    }
    ESP_LOGI(TAG, "HTTPS server on :443 (HTTP :80 redirects)");
    return ESP_OK;
}
