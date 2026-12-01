#pragma once
#include "lc_common.h"
#include "cJSON.h"

typedef enum { LC_ROLE_NONE = 0, LC_ROLE_VIEWER = 1, LC_ROLE_ADMIN = 2 } lc_role_t;

#define LC_MAX_USERS     6
#define LC_MAX_SESSIONS  10
#define LC_TOKEN_HEX     64
#define LC_CSRF_HEX      32

typedef struct {
    char user[24];
    lc_role_t role;
    char csrf[LC_CSRF_HEX + 1];
    bool must_change;
    int64_t created_us;
} lc_session_info_t;

typedef enum {
    LC_LOGIN_OK = 0,
    LC_LOGIN_BAD,          /* wrong user or password */
    LC_LOGIN_LOCKED,       /* rate limit / lockout active */
} lc_login_result_t;

void lc_auth_init(void);
bool lc_auth_has_users(void);

/* Password policy check. Returns NULL if acceptable, else a reason. */
const char *lc_auth_password_problem(const char *user, const char *pw);
bool lc_auth_valid_username(const char *u);

esp_err_t lc_auth_add_user(const char *user, const char *pw, lc_role_t role, bool must_change, const char **why);
esp_err_t lc_auth_delete_user(const char *user, const char **why);
esp_err_t lc_auth_set_password(const char *user, const char *pw, bool must_change, const char **why);
/* Verify a password without the rate limiter (used for re-auth of an active session; still throttled per user). */
bool lc_auth_check_password(const char *user, const char *pw);
cJSON *lc_auth_users_json(void);

/* Login with rate limiting. On success writes the token (hex) and session info. */
lc_login_result_t lc_auth_login(const char *user, const char *pw, const char *ip,
                                char token_out[LC_TOKEN_HEX + 1], lc_session_info_t *info, int *retry_after_s);
bool lc_session_check(const char *token, lc_session_info_t *out);
void lc_session_logout(const char *token);
void lc_session_kill_user(const char *user, const char *except_token);
void lc_session_kill_all(void);
int lc_session_count(void);
void lc_auth_factory_reset(void);
