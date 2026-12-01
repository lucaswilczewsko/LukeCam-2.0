#pragma once
#include "lc_common.h"
#include "lc_auth.h"
#include "esp_http_server.h"
#include "cJSON.h"

typedef struct {
    lc_session_info_t s;
    char token[LC_TOKEN_HEX + 1];
    char ip[40];
} lc_auth_ctx_t;

typedef esp_err_t (*lc_async_fn_t)(httpd_req_t *req, const lc_auth_ctx_t *ctx);

esp_err_t lc_http_start(void);

/* ---- helpers used by API handlers ---- */
void lc_http_sec_headers(httpd_req_t *req);
bool lc_http_host_ok(httpd_req_t *req);
void lc_http_client_ip(httpd_req_t *req, char *out, size_t len);
esp_err_t lc_http_json(httpd_req_t *req, int status, cJSON *j); /* takes ownership of j */
esp_err_t lc_http_error(httpd_req_t *req, int status, const char *msg);
esp_err_t lc_http_ok(httpd_req_t *req);
/* Reads and parses a JSON body (max bytes). On failure sends an error and returns NULL. */
cJSON *lc_http_read_json(httpd_req_t *req, size_t max);
bool lc_http_query(httpd_req_t *req, const char *key, char *out, size_t len);
/* Authenticates the request. Sends 401/403 and returns false on failure.
 * Non-GET requests additionally require a valid X-CSRF-Token header. */
bool lc_http_auth(httpd_req_t *req, lc_role_t min_role, bool allow_must_change, lc_auth_ctx_t *ctx);
/* Hands a long-running request (stream/download) to a worker task. */
esp_err_t lc_http_go_async(httpd_req_t *req, const lc_auth_ctx_t *ctx, lc_async_fn_t fn);
const char *lc_json_str(const cJSON *j, const char *key);

/* Implemented in lc_api.c */
void lc_api_register(httpd_handle_t h);
