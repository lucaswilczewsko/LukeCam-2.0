#include "lc_common.h"
#include <ctype.h>
#include <sys/time.h>
#include "esp_random.h"

static volatile bool s_time_valid;

bool lc_time_valid(void)
{
    if (s_time_valid) return true;
    /* Anything after 2024-01-01 is considered set (e.g. survived a soft reboot via RTC). */
    time_t now = time(NULL);
    if (now > 1704067200) { s_time_valid = true; }
    return s_time_valid;
}

void lc_time_set_valid(void) { s_time_valid = true; }

void lc_time_day_str(char out[9])
{
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(out, 9, "%Y%m%d", &tm);
}

void lc_time_hms_str(char out[7])
{
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(out, 7, "%H%M%S", &tm);
}

bool lc_ct_equal(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *x = a, *y = b;
    uint8_t r = 0;
    for (size_t i = 0; i < len; i++) r |= x[i] ^ y[i];
    return r == 0;
}

void lc_hex(const uint8_t *in, size_t n, char *out)
{
    static const char *h = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = h[in[i] >> 4];
        out[2 * i + 1] = h[in[i] & 0xf];
    }
    out[2 * n] = 0;
}

void lc_random_hex(char *out, size_t nbytes)
{
    uint8_t buf[64];
    if (nbytes > sizeof(buf)) nbytes = sizeof(buf);
    esp_fill_random(buf, nbytes);
    lc_hex(buf, nbytes, out);
    memset(buf, 0, sizeof(buf));
}

bool lc_valid_day(const char *s)
{
    if (!s || strlen(s) != 8) return false;
    for (int i = 0; i < 8; i++) if (!isdigit((unsigned char)s[i])) return false;
    return true;
}

bool lc_valid_fname(const char *s)
{
    if (!s) return false;
    size_t n = strlen(s);
    if (n == 0 || n > 48 || s[0] == '.') return false;
    if (strstr(s, "..")) return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!(isalnum((unsigned char)c) || c == '_' || c == '-' || c == '.')) return false;
    }
    return true;
}
