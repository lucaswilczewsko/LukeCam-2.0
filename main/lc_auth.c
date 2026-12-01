/*
 * Users, password hashing and sessions.
 *  - PBKDF2-HMAC-SHA256, 16-byte random salt, per-user iteration count.
 *  - Session tokens: 256-bit random; only SHA-256(token) is kept in RAM.
 *  - Idle + absolute session timeouts, max session count, CSRF token per session.
 *  - Per-IP exponential lockout and per-account lockout, constant-time compares,
 *    dummy hashing for unknown users to avoid user enumeration by timing.
 */
#include "lc_auth.h"
#include "lc_config.h"
#include "lc_audit.h"
#include <stdio.h>
#include <ctype.h>
#include "esp_timer.h"
#include "esp_random.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"

static const char *TAG = "auth";

#define PBKDF2_ITER      12000
#define SALT_LEN         16
#define HASH_LEN         32
#define SESSION_ABS_US   (12LL * 3600 * 1000000)
#define IP_SLOTS         16
#define ACCT_LOCK_FAILS  10
#define ACCT_LOCK_US     (5LL * 60 * 1000000)

typedef struct {
    char name[24];
    uint8_t role;
    uint8_t must_change;
    uint8_t salt[SALT_LEN];
    uint8_t hash[HASH_LEN];
    uint32_t iter;
} user_rec_t;

typedef struct {
    uint32_t version;
    user_rec_t u[LC_MAX_USERS];
} user_db_t;

typedef struct {
    bool used;
    uint8_t token_hash[32];
    lc_session_info_t info;
    int64_t last_us;
} session_t;

typedef struct {
    char ip[40];
    uint8_t fails;
    int64_t lock_until;
    int64_t last;
} ip_slot_t;

typedef struct {
    uint8_t fails;
    int64_t lock_until;
} acct_lock_t;

static user_db_t s_db;
static session_t s_sess[LC_MAX_SESSIONS];
static ip_slot_t s_ip[IP_SLOTS];
static acct_lock_t s_acct[LC_MAX_USERS];
static SemaphoreHandle_t s_mx;

static void lock(void) { xSemaphoreTakeRecursive(s_mx, portMAX_DELAY); }
static void unlock(void) { xSemaphoreGiveRecursive(s_mx); }

/* ---------------- crypto ---------------- */
static void pbkdf2_sha256(const uint8_t *pw, size_t pwlen, const uint8_t *salt, size_t saltlen,
                          uint32_t iter, uint8_t out[HASH_LEN])
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    mbedtls_md_setup(&ctx, md, 1);
    uint8_t u[HASH_LEN], t[HASH_LEN];
    uint8_t blk[4] = {0, 0, 0, 1};
    mbedtls_md_hmac_starts(&ctx, pw, pwlen);
    mbedtls_md_hmac_update(&ctx, salt, saltlen);
    mbedtls_md_hmac_update(&ctx, blk, 4);
    mbedtls_md_hmac_finish(&ctx, u);
    memcpy(t, u, HASH_LEN);
    for (uint32_t i = 1; i < iter; i++) {
        mbedtls_md_hmac_reset(&ctx);
        mbedtls_md_hmac_update(&ctx, u, HASH_LEN);
        mbedtls_md_hmac_finish(&ctx, u);
        for (int k = 0; k < HASH_LEN; k++) t[k] ^= u[k];
        if ((i & 0x3ff) == 0) taskYIELD();
    }
    memcpy(out, t, HASH_LEN);
    mbedtls_md_free(&ctx);
    memset(u, 0, sizeof(u));
    memset(t, 0, sizeof(t));
}

static void sha256(const void *d, size_t n, uint8_t out[32]) { mbedtls_sha256(d, n, out, 0); }

/* ---------------- persistence ---------------- */
static esp_err_t db_save(void)
{
    return lc_nvs_set_blob("users", &s_db, sizeof(s_db));
}

static int find_user(const char *name)
{
    for (int i = 0; i < LC_MAX_USERS; i++)
        if (s_db.u[i].name[0] && strcmp(s_db.u[i].name, name) == 0) return i;
    return -1;
}

void lc_auth_init(void)
{
    s_mx = xSemaphoreCreateRecursiveMutex();
    size_t len = sizeof(s_db);
    if (lc_nvs_get_blob("users", &s_db, &len) != ESP_OK || len != sizeof(s_db) || s_db.version != 1) {
        memset(&s_db, 0, sizeof(s_db));
        s_db.version = 1;
    }
    int n = 0;
    for (int i = 0; i < LC_MAX_USERS; i++) if (s_db.u[i].name[0]) n++;
    ESP_LOGI(TAG, "%d user account(s)", n);
}

bool lc_auth_has_users(void)
{
    lock();
    bool any = false;
    for (int i = 0; i < LC_MAX_USERS; i++) if (s_db.u[i].name[0] && s_db.u[i].role == LC_ROLE_ADMIN) any = true;
    unlock();
    return any;
}

/* ---------------- policy ---------------- */
bool lc_auth_valid_username(const char *u)
{
    if (!u) return false;
    size_t n = strlen(u);
    if (n < 3 || n > 23) return false;
    for (size_t i = 0; i < n; i++)
        if (!(isalnum((unsigned char)u[i]) || u[i] == '_' || u[i] == '.' || u[i] == '-')) return false;
    return true;
}

const char *lc_auth_password_problem(const char *user, const char *pw)
{
    static const char *common[] = {"password", "12345678", "123456789", "1234567890", "qwerty", "admin",
                                   "letmein", "welcome", "changeme", "lukecam", "iloveyou", "abc123",
                                   "11111111", "00000000", "passw0rd", "camera"};
    if (!pw) return "password missing";
    size_t n = strlen(pw);
    if (n < 10) return "password must be at least 10 characters";
    if (n > 64) return "password must be at most 64 characters";
    bool lower = false, upper = false, digit = false, other = false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)pw[i];
        if (c < 0x20 || c == 0x7f) return "password contains control characters";
        if (islower(c)) lower = true;
        else if (isupper(c)) upper = true;
        else if (isdigit(c)) digit = true;
        else other = true;
    }
    if ((lower + upper + digit + other) < 3) return "use at least 3 of: lowercase, uppercase, digits, symbols";
    char low[65];
    for (size_t i = 0; i <= n; i++) low[i] = (char)tolower((unsigned char)pw[i]);
    for (size_t i = 0; i < LC_ARRAY_SIZE(common); i++)
        if (strstr(low, common[i])) return "password contains a common word or sequence";
    if (user && user[0]) {
        char lu[24];
        size_t un = strlen(user);
        for (size_t i = 0; i <= un && i < sizeof(lu); i++) lu[i] = (char)tolower((unsigned char)user[i]);
        lu[sizeof(lu) - 1] = 0;
        if (strstr(low, lu)) return "password must not contain the username";
    }
    return NULL;
}

/* ---------------- users ---------------- */
static void set_pw(user_rec_t *u, const char *pw)
{
    esp_fill_random(u->salt, SALT_LEN);
    u->iter = PBKDF2_ITER;
    pbkdf2_sha256((const uint8_t *)pw, strlen(pw), u->salt, SALT_LEN, u->iter, u->hash);
}

esp_err_t lc_auth_add_user(const char *user, const char *pw, lc_role_t role, bool must_change, const char **why)
{
    *why = NULL;
    if (!lc_auth_valid_username(user)) { *why = "username: 3-23 chars, letters/digits/._-"; return ESP_ERR_INVALID_ARG; }
    if (role != LC_ROLE_ADMIN && role != LC_ROLE_VIEWER) { *why = "invalid role"; return ESP_ERR_INVALID_ARG; }
    const char *p = lc_auth_password_problem(user, pw);
    if (p) { *why = p; return ESP_ERR_INVALID_ARG; }
    lock();
    if (find_user(user) >= 0) { unlock(); *why = "user already exists"; return ESP_ERR_INVALID_STATE; }
    int slot = -1;
    for (int i = 0; i < LC_MAX_USERS; i++) if (!s_db.u[i].name[0]) { slot = i; break; }
    if (slot < 0) { unlock(); *why = "maximum number of users reached"; return ESP_ERR_NO_MEM; }
    user_rec_t *u = &s_db.u[slot];
    memset(u, 0, sizeof(*u));
    strlcpy(u->name, user, sizeof(u->name));
    u->role = role;
    u->must_change = must_change;
    set_pw(u, pw);
    s_acct[slot] = (acct_lock_t){0};
    esp_err_t e = db_save();
    unlock();
    return e;
}

esp_err_t lc_auth_delete_user(const char *user, const char **why)
{
    *why = NULL;
    lock();
    int i = find_user(user);
    if (i < 0) { unlock(); *why = "no such user"; return ESP_ERR_NOT_FOUND; }
    if (s_db.u[i].role == LC_ROLE_ADMIN) {
        int admins = 0;
        for (int k = 0; k < LC_MAX_USERS; k++) if (s_db.u[k].name[0] && s_db.u[k].role == LC_ROLE_ADMIN) admins++;
        if (admins <= 1) { unlock(); *why = "cannot delete the last administrator"; return ESP_ERR_INVALID_STATE; }
    }
    memset(&s_db.u[i], 0, sizeof(user_rec_t));
    esp_err_t e = db_save();
    lc_session_kill_user(user, NULL);
    unlock();
    return e;
}

esp_err_t lc_auth_set_password(const char *user, const char *pw, bool must_change, const char **why)
{
    *why = NULL;
    const char *p = lc_auth_password_problem(user, pw);
    if (p) { *why = p; return ESP_ERR_INVALID_ARG; }
    lock();
    int i = find_user(user);
    if (i < 0) { unlock(); *why = "no such user"; return ESP_ERR_NOT_FOUND; }
    set_pw(&s_db.u[i], pw);
    s_db.u[i].must_change = must_change;
    s_acct[i] = (acct_lock_t){0};
    esp_err_t e = db_save();
    unlock();
    return e;
}

static bool verify_locked(int idx, const char *pw)
{
    /* Always run one PBKDF2 so unknown users cost the same time. */
    static const uint8_t dummy_salt[SALT_LEN] = {0x5a};
    uint8_t h[HASH_LEN];
    if (idx < 0) {
        pbkdf2_sha256((const uint8_t *)pw, strlen(pw), dummy_salt, SALT_LEN, PBKDF2_ITER, h);
        return false;
    }
    user_rec_t *u = &s_db.u[idx];
    pbkdf2_sha256((const uint8_t *)pw, strlen(pw), u->salt, SALT_LEN, u->iter, h);
    bool ok = lc_ct_equal(h, u->hash, HASH_LEN);
    memset(h, 0, sizeof(h));
    return ok;
}

bool lc_auth_check_password(const char *user, const char *pw)
{
    if (!user || !pw || strlen(pw) > 64) return false;
    lock();
    int i = find_user(user);
    int64_t now = esp_timer_get_time();
    if (i >= 0 && s_acct[i].lock_until > now) { unlock(); return false; }
    bool ok = verify_locked(i, pw);
    if (i >= 0) {
        if (ok) s_acct[i].fails = 0;
        else if (++s_acct[i].fails >= ACCT_LOCK_FAILS) { s_acct[i].lock_until = now + ACCT_LOCK_US; s_acct[i].fails = 0; }
    }
    unlock();
    return ok;
}

cJSON *lc_auth_users_json(void)
{
    cJSON *arr = cJSON_CreateArray();
    lock();
    for (int i = 0; i < LC_MAX_USERS; i++) {
        if (!s_db.u[i].name[0]) continue;
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "user", s_db.u[i].name);
        cJSON_AddStringToObject(o, "role", s_db.u[i].role == LC_ROLE_ADMIN ? "admin" : "viewer");
        cJSON_AddBoolToObject(o, "must_change", s_db.u[i].must_change);
        cJSON_AddBoolToObject(o, "locked", s_acct[i].lock_until > esp_timer_get_time());
        cJSON_AddItemToArray(arr, o);
    }
    unlock();
    return arr;
}

/* ---------------- rate limiting ---------------- */
static ip_slot_t *ip_slot(const char *ip, bool create)
{
    int64_t now = esp_timer_get_time();
    ip_slot_t *oldest = &s_ip[0];
    for (int i = 0; i < IP_SLOTS; i++) {
        if (s_ip[i].ip[0] && strcmp(s_ip[i].ip, ip) == 0) return &s_ip[i];
        if (s_ip[i].last < oldest->last) oldest = &s_ip[i];
    }
    if (!create) return NULL;
    /* Never evict a slot that is currently locked unless it is the oldest anyway. */
    memset(oldest, 0, sizeof(*oldest));
    strlcpy(oldest->ip, ip, sizeof(oldest->ip));
    oldest->last = now;
    return oldest;
}

/* ---------------- sessions ---------------- */
static void sessions_expire(void)
{
    int64_t now = esp_timer_get_time();
    int64_t idle = (int64_t)g_cfg.session_idle_min * 60 * 1000000;
    for (int i = 0; i < LC_MAX_SESSIONS; i++) {
        if (!s_sess[i].used) continue;
        if (now - s_sess[i].last_us > idle || now - s_sess[i].info.created_us > SESSION_ABS_US)
            memset(&s_sess[i], 0, sizeof(session_t));
    }
}

static void session_create(int uidx, char token_out[LC_TOKEN_HEX + 1], lc_session_info_t *info)
{
    sessions_expire();
    int slot = -1;
    int64_t oldest = INT64_MAX;
    for (int i = 0; i < LC_MAX_SESSIONS; i++) {
        if (!s_sess[i].used) { slot = i; break; }
        if (s_sess[i].last_us < oldest) { oldest = s_sess[i].last_us; slot = i; }
    }
    session_t *s = &s_sess[slot];
    memset(s, 0, sizeof(*s));
    uint8_t tok[32];
    esp_fill_random(tok, sizeof(tok));
    lc_hex(tok, sizeof(tok), token_out);
    sha256(token_out, LC_TOKEN_HEX, s->token_hash);
    memset(tok, 0, sizeof(tok));
    s->used = true;
    strlcpy(s->info.user, s_db.u[uidx].name, sizeof(s->info.user));
    s->info.role = s_db.u[uidx].role;
    s->info.must_change = s_db.u[uidx].must_change;
    s->info.created_us = s->last_us = esp_timer_get_time();
    lc_random_hex(s->info.csrf, LC_CSRF_HEX / 2);
    *info = s->info;
}

lc_login_result_t lc_auth_login(const char *user, const char *pw, const char *ip,
                                char token_out[LC_TOKEN_HEX + 1], lc_session_info_t *info, int *retry_after_s)
{
    *retry_after_s = 0;
    if (!user || !pw || strlen(user) > 23 || strlen(pw) > 64) return LC_LOGIN_BAD;
    lock();
    int64_t now = esp_timer_get_time();
    ip_slot_t *slot = ip_slot(ip, true);
    slot->last = now;
    if (slot->lock_until > now) {
        *retry_after_s = (int)((slot->lock_until - now) / 1000000) + 1;
        unlock();
        return LC_LOGIN_LOCKED;
    }
    int idx = find_user(user);
    if (idx >= 0 && s_acct[idx].lock_until > now) {
        *retry_after_s = (int)((s_acct[idx].lock_until - now) / 1000000) + 1;
        unlock();
        lc_audit(LC_AUD_SEC, user, ip, "login refused: account temporarily locked");
        return LC_LOGIN_LOCKED;
    }
    bool ok = verify_locked(idx, pw);
    if (!ok) {
        slot->fails++;
        if (slot->fails >= 5) {
            int shift = slot->fails - 5;
            if (shift > 4) shift = 4;
            int64_t lock_s = 60LL << shift;            /* 1,2,4,8,16 min */
            slot->lock_until = now + lock_s * 1000000;
            *retry_after_s = (int)lock_s;
            lc_audit(LC_AUD_SEC, user, ip, "too many failed logins: IP locked for %d s", (int)lock_s);
        }
        if (idx >= 0 && ++s_acct[idx].fails >= ACCT_LOCK_FAILS) {
            s_acct[idx].lock_until = now + ACCT_LOCK_US;
            s_acct[idx].fails = 0;
            lc_audit(LC_AUD_SEC, user, ip, "account locked for 5 min after repeated failures");
        }
        bool now_locked = slot->lock_until > now;
        unlock();
        lc_audit(LC_AUD_SEC, user, ip, "login failed");
        return now_locked ? LC_LOGIN_LOCKED : LC_LOGIN_BAD;
    }
    slot->fails = 0;
    slot->lock_until = 0;
    s_acct[idx].fails = 0;
    session_create(idx, token_out, info);
    unlock();
    lc_audit(LC_AUD_INFO, user, ip, "login");
    return LC_LOGIN_OK;
}

bool lc_session_check(const char *token, lc_session_info_t *out)
{
    if (!token || strlen(token) != LC_TOKEN_HEX) return false;
    uint8_t h[32];
    sha256(token, LC_TOKEN_HEX, h);
    bool found = false;
    lock();
    sessions_expire();
    for (int i = 0; i < LC_MAX_SESSIONS; i++) {
        if (s_sess[i].used && lc_ct_equal(s_sess[i].token_hash, h, 32)) {
            s_sess[i].last_us = esp_timer_get_time();
            /* reflect current role / must_change state */
            int u = find_user(s_sess[i].info.user);
            if (u < 0) { memset(&s_sess[i], 0, sizeof(session_t)); break; }
            s_sess[i].info.role = s_db.u[u].role;
            s_sess[i].info.must_change = s_db.u[u].must_change;
            if (out) *out = s_sess[i].info;
            found = true;
            break;
        }
    }
    unlock();
    return found;
}

void lc_session_logout(const char *token)
{
    if (!token || strlen(token) != LC_TOKEN_HEX) return;
    uint8_t h[32];
    sha256(token, LC_TOKEN_HEX, h);
    lock();
    for (int i = 0; i < LC_MAX_SESSIONS; i++)
        if (s_sess[i].used && lc_ct_equal(s_sess[i].token_hash, h, 32)) memset(&s_sess[i], 0, sizeof(session_t));
    unlock();
}

void lc_session_kill_user(const char *user, const char *except_token)
{
    uint8_t h[32] = {0};
    bool has_ex = except_token && strlen(except_token) == LC_TOKEN_HEX;
    if (has_ex) sha256(except_token, LC_TOKEN_HEX, h);
    lock();
    for (int i = 0; i < LC_MAX_SESSIONS; i++) {
        if (!s_sess[i].used || strcmp(s_sess[i].info.user, user) != 0) continue;
        if (has_ex && lc_ct_equal(s_sess[i].token_hash, h, 32)) continue;
        memset(&s_sess[i], 0, sizeof(session_t));
    }
    unlock();
}

void lc_session_kill_all(void)
{
    lock();
    memset(s_sess, 0, sizeof(s_sess));
    unlock();
}

int lc_session_count(void)
{
    int n = 0;
    lock();
    sessions_expire();
    for (int i = 0; i < LC_MAX_SESSIONS; i++) if (s_sess[i].used) n++;
    unlock();
    return n;
}

void lc_auth_factory_reset(void)
{
    lock();
    memset(&s_db, 0, sizeof(s_db));
    s_db.version = 1;
    lc_session_kill_all();
    unlock();
}
