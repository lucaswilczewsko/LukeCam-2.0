#include "lc_avi.h"
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include "esp_heap_caps.h"

#define HDR_SIZE      224
#define MOVI_FOURCC   220   /* offset of 'movi' fourcc */
#define MOVI_LISTSZ   216   /* offset of movi LIST size */
#define IOBUF_SIZE    (16 * 1024)

static void put32(uint8_t *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static void put16(uint8_t *p, uint16_t v) { p[0] = v; p[1] = v >> 8; }
static uint32_t get32(const uint8_t *p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }

static void build_header(uint8_t *h, uint16_t w, uint16_t hh, uint32_t frames, uint32_t usec, uint32_t movi_bytes,
                         uint32_t max_frame, bool has_index)
{
    memset(h, 0, HDR_SIZE);
    uint32_t idx_bytes = has_index ? 8 + frames * 16 : 0;
    memcpy(h + 0, "RIFF", 4);
    put32(h + 4, HDR_SIZE - 8 + movi_bytes + idx_bytes);
    memcpy(h + 8, "AVI ", 4);
    memcpy(h + 12, "LIST", 4);
    put32(h + 16, 192);
    memcpy(h + 20, "hdrl", 4);
    memcpy(h + 24, "avih", 4);
    put32(h + 28, 56);
    uint8_t *a = h + 32;
    put32(a + 0, usec);
    put32(a + 4, usec ? (uint32_t)((uint64_t)max_frame * 1000000 / usec) : 0);
    put32(a + 12, has_index ? 0x10 : 0);   /* AVIF_HASINDEX */
    put32(a + 16, frames);
    put32(a + 24, 1);
    put32(a + 28, max_frame);
    put32(a + 32, w);
    put32(a + 36, hh);
    memcpy(h + 88, "LIST", 4);
    put32(h + 92, 116);
    memcpy(h + 96, "strl", 4);
    memcpy(h + 100, "strh", 4);
    put32(h + 104, 56);
    uint8_t *s = h + 108;
    memcpy(s + 0, "vids", 4);
    memcpy(s + 4, "MJPG", 4);
    put32(s + 20, usec ? usec : 100000);   /* dwScale (usec) */
    put32(s + 24, 1000000);                /* dwRate */
    put32(s + 32, frames);                 /* dwLength */
    put32(s + 36, max_frame);
    put32(s + 40, 0xFFFFFFFF);             /* quality */
    put16(s + 52, w);
    put16(s + 54, hh);
    memcpy(h + 164, "strf", 4);
    put32(h + 168, 40);
    uint8_t *b = h + 172;
    put32(b + 0, 40);
    put32(b + 4, w);
    put32(b + 8, hh);
    put16(b + 12, 1);
    put16(b + 14, 24);
    memcpy(b + 16, "MJPG", 4);
    put32(b + 20, (uint32_t)w * hh * 3);
    memcpy(h + 212, "LIST", 4);
    put32(h + MOVI_LISTSZ, 4 + movi_bytes);
    memcpy(h + MOVI_FOURCC, "movi", 4);
}

esp_err_t lc_avi_open(lc_avi_writer_t *a, const char *path, uint16_t w, uint16_t h, int fps_hint)
{
    memset(a, 0, sizeof(*a));
    a->f = fopen(path, "wb");
    if (!a->f) return ESP_FAIL;
    a->iobuf = heap_caps_malloc(IOBUF_SIZE, MALLOC_CAP_INTERNAL | MALLOC_CAP_DMA);
    if (a->iobuf) setvbuf(a->f, a->iobuf, _IOFBF, IOBUF_SIZE);
    a->w = w;
    a->h = h;
    a->idx_cap = 4096;
    a->idx = heap_caps_malloc(a->idx_cap * 8, MALLOC_CAP_SPIRAM);
    uint8_t hdr[HDR_SIZE];
    build_header(hdr, w, h, 0, fps_hint ? 1000000 / fps_hint : 100000, 0, 0, false);
    if (!a->idx || fwrite(hdr, 1, HDR_SIZE, a->f) != HDR_SIZE) {
        fclose(a->f);
        a->f = NULL;
        free(a->iobuf);
        heap_caps_free(a->idx);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t lc_avi_add(lc_avi_writer_t *a, const uint8_t *jpg, size_t len, int64_t ts_us)
{
    if (!a->f || a->err) return ESP_FAIL;
    if (a->frames == a->idx_cap) {
        uint32_t ncap = a->idx_cap * 2;
        uint32_t *n = heap_caps_realloc(a->idx, ncap * 8, MALLOC_CAP_SPIRAM);
        if (!n) return ESP_ERR_NO_MEM;
        a->idx = n;
        a->idx_cap = ncap;
    }
    uint8_t ch[8];
    memcpy(ch, "00dc", 4);
    uint32_t padded = (len + 1) & ~1u;
    put32(ch + 4, len);
    uint32_t off = 4 + a->movi_bytes; /* offset of chunk header relative to 'movi' */
    if (fwrite(ch, 1, 8, a->f) != 8 || fwrite(jpg, 1, len, a->f) != len) { a->err = true; return ESP_FAIL; }
    if (padded != len) { uint8_t z = 0; if (fwrite(&z, 1, 1, a->f) != 1) { a->err = true; return ESP_FAIL; } }
    a->idx[a->frames * 2] = off;
    a->idx[a->frames * 2 + 1] = len;
    a->frames++;
    a->movi_bytes += 8 + padded;
    if (len > a->max_frame) a->max_frame = len;
    if (a->frames == 1) a->t0_us = ts_us;
    a->tlast_us = ts_us;
    return ESP_OK;
}

static esp_err_t finalize(FILE *f, uint16_t w, uint16_t h, uint32_t frames, const uint32_t *idx, uint32_t movi_bytes,
                          uint32_t max_frame, uint32_t usec)
{
    uint8_t ih[8];
    memcpy(ih, "idx1", 4);
    put32(ih + 4, frames * 16);
    if (fwrite(ih, 1, 8, f) != 8) return ESP_FAIL;
    uint8_t e[16 * 32];
    uint32_t n = 0;
    for (uint32_t i = 0; i < frames; i++) {
        uint8_t *p = e + n * 16;
        memcpy(p, "00dc", 4);
        put32(p + 4, 0x10);
        put32(p + 8, idx[i * 2]);
        put32(p + 12, idx[i * 2 + 1]);
        if (++n == 32 || i == frames - 1) {
            if (fwrite(e, 16, n, f) != n) return ESP_FAIL;
            n = 0;
        }
    }
    uint8_t hdr[HDR_SIZE];
    build_header(hdr, w, h, frames, usec, movi_bytes, max_frame, true);
    if (fseek(f, 0, SEEK_SET) != 0 || fwrite(hdr, 1, HDR_SIZE, f) != HDR_SIZE) return ESP_FAIL;
    return ESP_OK;
}

esp_err_t lc_avi_close(lc_avi_writer_t *a, uint32_t *dur_s)
{
    if (!a->f) return ESP_FAIL;
    esp_err_t e = ESP_FAIL;
    uint64_t span = a->frames > 1 ? (uint64_t)(a->tlast_us - a->t0_us) : 0;
    uint32_t usec = a->frames > 1 ? (uint32_t)(span / (a->frames - 1)) : 100000;
    if (usec < 20000) usec = 20000;
    if (!a->err) e = finalize(a->f, a->w, a->h, a->frames, a->idx, a->movi_bytes, a->max_frame, usec);
    if (fclose(a->f) != 0) e = ESP_FAIL;
    a->f = NULL;
    free(a->iobuf);
    heap_caps_free(a->idx);
    a->idx = NULL;
    if (dur_s) *dur_s = (uint32_t)(((uint64_t)a->frames * usec) / 1000000);
    return e;
}

/* ---------------- reader ---------------- */
static esp_err_t scan_chunks(lc_avi_reader_t *r, long file_size, uint32_t *movi_bytes)
{
    /* Walk '00dc' chunks after the header (used when idx1 is missing). */
    uint32_t cap = 1024, n = 0;
    r->idx = heap_caps_malloc(cap * 8, MALLOC_CAP_SPIRAM);
    if (!r->idx) return ESP_ERR_NO_MEM;
    long pos = HDR_SIZE;
    uint8_t ch[8];
    while (pos + 8 <= file_size) {
        if (fseek(r->f, pos, SEEK_SET) != 0 || fread(ch, 1, 8, r->f) != 8) break;
        if (memcmp(ch, "00dc", 4) != 0) break;
        uint32_t len = get32(ch + 4);
        if (len == 0 || pos + 8 + (long)len > file_size) break;
        if (n == cap) {
            uint32_t *nn = heap_caps_realloc(r->idx, cap * 2 * 8, MALLOC_CAP_SPIRAM);
            if (!nn) break;
            r->idx = nn;
            cap *= 2;
        }
        r->idx[n * 2] = pos + 8;
        r->idx[n * 2 + 1] = len;
        n++;
        pos += 8 + ((len + 1) & ~1u);
    }
    r->frames = n;
    if (movi_bytes) *movi_bytes = pos - HDR_SIZE;
    return ESP_OK;
}

esp_err_t lc_avi_reader_open(lc_avi_reader_t *r, const char *path)
{
    memset(r, 0, sizeof(*r));
    r->f = fopen(path, "rb");
    if (!r->f) return ESP_ERR_NOT_FOUND;
    struct stat st;
    if (fstat(fileno(r->f), &st) != 0 || st.st_size < HDR_SIZE) goto bad;
    uint8_t h[HDR_SIZE];
    if (fread(h, 1, HDR_SIZE, r->f) != HDR_SIZE) goto bad;
    if (memcmp(h, "RIFF", 4) || memcmp(h + 8, "AVI ", 4) || memcmp(h + MOVI_FOURCC, "movi", 4)) goto bad;
    r->usec_per_frame = get32(h + 32);
    r->w = get32(h + 64);
    r->h = get32(h + 68);
    uint32_t frames = get32(h + 48);
    uint32_t movi_size = get32(h + MOVI_LISTSZ);
    long idx_pos = MOVI_FOURCC + (long)movi_size;
    uint8_t ih[8];
    bool have_idx = false;
    if (frames > 0 && idx_pos + 8 <= st.st_size && fseek(r->f, idx_pos, SEEK_SET) == 0 && fread(ih, 1, 8, r->f) == 8 &&
        !memcmp(ih, "idx1", 4) && get32(ih + 4) == frames * 16 && idx_pos + 8 + (long)frames * 16 <= st.st_size) {
        r->idx = heap_caps_malloc(frames * 8, MALLOC_CAP_SPIRAM);
        if (!r->idx) goto bad;
        uint8_t e[16];
        have_idx = true;
        for (uint32_t i = 0; i < frames; i++) {
            if (fread(e, 1, 16, r->f) != 16) { have_idx = false; break; }
            r->idx[i * 2] = MOVI_FOURCC + get32(e + 8) + 8;
            r->idx[i * 2 + 1] = get32(e + 12);
        }
        r->frames = frames;
        if (!have_idx) { heap_caps_free(r->idx); r->idx = NULL; }
    }
    if (!have_idx && scan_chunks(r, st.st_size, NULL) != ESP_OK) goto bad;
    if (!r->usec_per_frame || r->usec_per_frame > 2000000) r->usec_per_frame = 100000;
    return ESP_OK;
bad:
    lc_avi_reader_close(r);
    return ESP_FAIL;
}

int lc_avi_reader_frame(lc_avi_reader_t *r, uint32_t i, uint8_t *buf, size_t cap)
{
    if (i >= r->frames) return -1;
    uint32_t off = r->idx[i * 2], len = r->idx[i * 2 + 1];
    if (len > cap) return -1;
    if (fseek(r->f, off, SEEK_SET) != 0 || fread(buf, 1, len, r->f) != len) return -1;
    return (int)len;
}

void lc_avi_reader_close(lc_avi_reader_t *r)
{
    if (r->f) fclose(r->f);
    heap_caps_free(r->idx);
    memset(r, 0, sizeof(*r));
}

int lc_avi_repair(const char *path)
{
    lc_avi_reader_t r = {0};
    r.f = fopen(path, "r+b");
    if (!r.f) return -1;
    struct stat st;
    if (fstat(fileno(r.f), &st) != 0 || st.st_size < HDR_SIZE) { fclose(r.f); return -1; }
    uint8_t h[HDR_SIZE];
    if (fread(h, 1, HDR_SIZE, r.f) != HDR_SIZE || memcmp(h, "RIFF", 4)) { fclose(r.f); return -1; }
    uint16_t w = get32(h + 64), hh = get32(h + 68);
    uint32_t usec = get32(h + 32);
    uint32_t movi_bytes = 0;
    if (scan_chunks(&r, st.st_size, &movi_bytes) != ESP_OK || r.frames == 0) { lc_avi_reader_close(&r); return -1; }
    /* convert absolute data offsets to idx1 form (relative to 'movi', pointing at chunk header) */
    uint32_t max_frame = 0;
    for (uint32_t i = 0; i < r.frames; i++) {
        r.idx[i * 2] = r.idx[i * 2] - 8 - MOVI_FOURCC;
        if (r.idx[i * 2 + 1] > max_frame) max_frame = r.idx[i * 2 + 1];
    }
    long end = HDR_SIZE + movi_bytes;
    fflush(r.f);
    if (ftruncate(fileno(r.f), end) != 0 || fseek(r.f, end, SEEK_SET) != 0) { lc_avi_reader_close(&r); return -1; }
    if (!usec || usec > 2000000) usec = 100000;
    esp_err_t e = finalize(r.f, w, hh, r.frames, r.idx, movi_bytes, max_frame, usec);
    int dur = (int)(((uint64_t)r.frames * usec) / 1000000);
    lc_avi_reader_close(&r);
    return e == ESP_OK ? dur : -1;
}
