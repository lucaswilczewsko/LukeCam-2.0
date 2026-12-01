#pragma once
#include "lc_common.h"
#include "cJSON.h"

typedef enum { LC_AUD_INFO = 0, LC_AUD_WARN = 1, LC_AUD_SEC = 2 } lc_aud_level_t;

void lc_audit_init(void);
/* user/ip may be NULL. Messages are truncated to 95 chars. */
void lc_audit(lc_aud_level_t lvl, const char *user, const char *ip, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
cJSON *lc_audit_to_json(void);
/* Flushes RAM entries to SD (called periodically). */
void lc_audit_flush(void);
