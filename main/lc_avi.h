#pragma once
#include "lc_common.h"
#include <stdio.h>

typedef struct {
    FILE *f;
    char *iobuf;
    uint32_t frames;
    uint32_t *idx;        /* pairs: offset (rel. to 'movi'), size */
    uint32_t idx_cap;
    uint32_t movi_bytes;  /* bytes after 'movi' fourcc */
    uint32_t max_frame;
    uint16_t w, h;
    int64_t t0_us, tlast_us;
    bool err;
} lc_avi_writer_t;

esp_err_t lc_avi_open(lc_avi_writer_t *a, const char *path, uint16_t w, uint16_t h, int fps_hint);
esp_err_t lc_avi_add(lc_avi_writer_t *a, const uint8_t *jpg, size_t len, int64_t ts_us);
/* Writes index, patches header and closes. Returns duration in seconds via *dur_s. */
esp_err_t lc_avi_close(lc_avi_writer_t *a, uint32_t *dur_s);

typedef struct {
    FILE *f;
    uint32_t frames;
    uint32_t usec_per_frame;
    uint16_t w, h;
    uint32_t *idx;   /* pairs: absolute file offset of data, size */
} lc_avi_reader_t;

esp_err_t lc_avi_reader_open(lc_avi_reader_t *r, const char *path);
/* Reads frame i into buf. Returns length or -1. */
int lc_avi_reader_frame(lc_avi_reader_t *r, uint32_t i, uint8_t *buf, size_t cap);
void lc_avi_reader_close(lc_avi_reader_t *r);
/* Rebuilds header/index of an interrupted recording. Returns duration seconds or -1. */
int lc_avi_repair(const char *path);
