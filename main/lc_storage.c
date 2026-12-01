#include "lc_storage.h"
#include "lc_board.h"
#include "lc_config.h"
#include "lc_audit.h"
#include <stdio.h>
#include <stdlib.h>
#include <dirent.h>
#include <sys/stat.h>
#include <errno.h>
#include "esp_vfs_fat.h"
#include "sdmmc_cmd.h"
#include "driver/sdmmc_host.h"
#include "esp_timer.h"
#include "ff.h"

static const char *TAG = "storage";

static sdmmc_card_t *s_card;
static volatile bool s_ready;
static volatile int s_io_errors;
static uint64_t s_total, s_free;
static int64_t s_last_stat;
static char s_card_name[16];
static SemaphoreHandle_t s_mx;

static esp_err_t mount(void)
{
    esp_vfs_fat_sdmmc_mount_config_t mc = {
        .format_if_mount_failed = false,
        .max_files = 10,
        .allocation_unit_size = 32 * 1024,
        .disk_status_check_enable = true,
    };
    sdmmc_host_t host = SDMMC_HOST_DEFAULT();
    host.max_freq_khz = SDMMC_FREQ_HIGHSPEED;
    sdmmc_slot_config_t slot = SDMMC_SLOT_CONFIG_DEFAULT();
    slot.width = 1;
    slot.clk = LC_SD_PIN_CLK;
    slot.cmd = LC_SD_PIN_CMD;
    slot.d0 = LC_SD_PIN_D0;
    slot.flags |= SDMMC_SLOT_FLAG_INTERNAL_PULLUP;
    esp_err_t e = esp_vfs_fat_sdmmc_mount(LC_SD_MOUNT, &host, &slot, &mc, &s_card);
    if (e != ESP_OK && host.max_freq_khz != SDMMC_FREQ_DEFAULT) {
        /* retry at default speed for marginal wiring */
        host.max_freq_khz = SDMMC_FREQ_DEFAULT;
        e = esp_vfs_fat_sdmmc_mount(LC_SD_MOUNT, &host, &slot, &mc, &s_card);
    }
    if (e != ESP_OK) return e;
    strlcpy(s_card_name, s_card->cid.name, sizeof(s_card_name));
    lc_mkdir_p(LC_DIR_REC);
    lc_mkdir_p(LC_DIR_EVT);
    lc_mkdir_p(LC_DIR_SNAP);
    lc_mkdir_p(LC_DIR_SYS);
    s_ready = true;
    s_io_errors = 0;
    s_last_stat = 0;
    lc_storage_tick();
    ESP_LOGI(TAG, "microSD mounted: %s, %llu MB total, %llu MB free", s_card_name,
             (unsigned long long)(s_total >> 20), (unsigned long long)(s_free >> 20));
    lc_audit(LC_AUD_INFO, NULL, NULL, "microSD mounted (%llu MB)", (unsigned long long)(s_total >> 20));
    return ESP_OK;
}

static void unmount(void)
{
    if (!s_card) return;
    s_ready = false;
    esp_vfs_fat_sdcard_unmount(LC_SD_MOUNT, s_card);
    s_card = NULL;
}

esp_err_t lc_storage_init(void)
{
    s_mx = xSemaphoreCreateRecursiveMutex();
    esp_err_t e = mount();
    if (e != ESP_OK) {
        ESP_LOGW(TAG, "microSD not available (%s) - will retry", esp_err_to_name(e));
        lc_audit(LC_AUD_WARN, NULL, NULL, "microSD not detected");
    }
    return e;
}

bool lc_storage_ready(void) { return s_ready; }
uint64_t lc_storage_free_bytes(void) { return s_free; }
uint64_t lc_storage_total_bytes(void) { return s_total; }

void lc_storage_io_error(void) { s_io_errors++; }

static void update_stats(void)
{
    FATFS *fs;
    DWORD fre;
    if (f_getfree("0:", &fre, &fs) == FR_OK) {
        uint64_t csz = (uint64_t)fs->csize * FF_SS_SDCARD;
        s_total = (uint64_t)(fs->n_fatent - 2) * csz;
        s_free = (uint64_t)fre * csz;
    }
}

void lc_storage_tick(void)
{
    xSemaphoreTakeRecursive(s_mx, portMAX_DELAY);
    int64_t now = esp_timer_get_time();
    if (!s_ready) {
        static int64_t last_try;
        if (now - last_try > 15LL * 1000000) {
            last_try = now;
            unmount();
            if (mount() != ESP_OK) s_card = NULL;
        }
    } else {
        if (s_io_errors > 3 || (s_card && sdmmc_get_status(s_card) != ESP_OK)) {
            ESP_LOGW(TAG, "microSD error - unmounting");
            lc_audit(LC_AUD_WARN, NULL, NULL, "microSD removed or failing");
            unmount();
        } else if (now - s_last_stat > 20LL * 1000000 || s_last_stat == 0) {
            s_last_stat = now;
            update_stats();
        }
    }
    xSemaphoreGiveRecursive(s_mx);
}

esp_err_t lc_mkdir_p(const char *path)
{
    char tmp[96];
    strlcpy(tmp, path, sizeof(tmp));
    for (char *p = tmp + strlen(LC_SD_MOUNT) + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            mkdir(tmp, 0775);
            *p = '/';
        }
    }
    if (mkdir(tmp, 0775) != 0 && errno != EEXIST) return ESP_FAIL;
    return ESP_OK;
}

static int cmp_desc(const void *a, const void *b) { return strcmp(*(char *const *)b, *(char *const *)a); }
static int cmp_asc(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* Collects sorted names in dir. Caller frees list and entries. */
static int list_names(const char *dir, bool dirs_only, char ***out, bool desc)
{
    *out = NULL;
    DIR *d = opendir(dir);
    if (!d) return 0;
    int cap = 32, n = 0;
    char **v = malloc(cap * sizeof(char *));
    struct dirent *de;
    while (v && (de = readdir(d))) {
        if (de->d_name[0] == '.') continue;
        if (dirs_only && de->d_type != DT_DIR) continue;
        if (!dirs_only && de->d_type == DT_DIR) continue;
        if (n == cap) {
            cap *= 2;
            char **nv = realloc(v, cap * sizeof(char *));
            if (!nv) break;
            v = nv;
        }
        v[n++] = strdup(de->d_name);
    }
    closedir(d);
    if (v) qsort(v, n, sizeof(char *), desc ? cmp_desc : cmp_asc);
    *out = v;
    return n;
}

static void free_names(char **v, int n)
{
    for (int i = 0; i < n; i++) free(v[i]);
    free(v);
}

cJSON *lc_storage_list_days(const char *base)
{
    cJSON *arr = cJSON_CreateArray();
    if (!s_ready) return arr;
    char **v;
    int n = list_names(base, true, &v, true);
    for (int i = 0; i < n; i++) if (lc_valid_day(v[i])) cJSON_AddItemToArray(arr, cJSON_CreateString(v[i]));
    free_names(v, n);
    return arr;
}

uint64_t lc_storage_make_room(uint64_t min_free)
{
    if (!s_ready) return 0;
    xSemaphoreTakeRecursive(s_mx, portMAX_DELAY);
    update_stats();
    uint64_t freed = 0;
    int deleted = 0;
    char today[9];
    lc_time_day_str(today);
    /* Delete oldest recording files first, then matching event folders. */
    while (s_free < min_free) {
        char **days;
        int nd = list_names(LC_DIR_REC, true, &days, false);
        if (nd == 0) { free_names(days, nd); break; }
        bool progress = false;
        for (int i = 0; i < nd && s_free < min_free; i++) {
            char path[96];
            snprintf(path, sizeof(path), LC_DIR_REC "/%s", days[i]);
            char **files;
            int nf = list_names(path, false, &files, false);
            for (int k = 0; k < nf && s_free < min_free; k++) {
                if (strstr(files[k], ".tmp")) continue; /* never delete an active recording */
                char fp[160];
                snprintf(fp, sizeof(fp), "%s/%s", path, files[k]);
                struct stat st;
                if (stat(fp, &st) == 0 && unlink(fp) == 0) {
                    freed += st.st_size;
                    s_free += st.st_size;
                    deleted++;
                    progress = true;
                }
            }
            if (nf == 0 && strcmp(days[i], today) != 0) {
                rmdir(path);
                /* remove event folder for that day too */
                char ep[96], ej[96];
                snprintf(ep, sizeof(ep), LC_DIR_EVT "/%s", days[i]);
                char **ef;
                int ne = list_names(ep, false, &ef, false);
                for (int k = 0; k < ne; k++) {
                    char fp[160];
                    snprintf(fp, sizeof(fp), "%s/%s", ep, ef[k]);
                    unlink(fp);
                }
                free_names(ef, ne);
                rmdir(ep);
                snprintf(ej, sizeof(ej), LC_DIR_EVT "/%s.jsonl", days[i]);
                unlink(ej);
                progress = true;
            }
            free_names(files, nf);
        }
        free_names(days, nd);
        update_stats();
        if (!progress) break;
    }
    xSemaphoreGiveRecursive(s_mx);
    if (deleted) lc_audit(LC_AUD_INFO, NULL, NULL, "loop recording: removed %d old file(s), %llu MB", deleted,
                          (unsigned long long)(freed >> 20));
    return freed;
}

cJSON *lc_storage_status_json(void)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddBoolToObject(o, "ready", s_ready);
    if (s_ready) {
        cJSON_AddStringToObject(o, "card", s_card_name);
        cJSON_AddNumberToObject(o, "total_mb", (double)(s_total >> 20));
        cJSON_AddNumberToObject(o, "free_mb", (double)(s_free >> 20));
        cJSON_AddNumberToObject(o, "used_pct", s_total ? (int)(100 - (s_free * 100 / s_total)) : 0);
        if (s_card) {
            cJSON_AddNumberToObject(o, "speed_khz", s_card->max_freq_khz);
            cJSON_AddStringToObject(o, "type", (s_card->ocr & (1 << 30)) ? "SDHC/SDXC" : "SDSC");
        }
    }
    return o;
}

esp_err_t lc_storage_format(void)
{
    if (!s_ready || !s_card) return ESP_ERR_INVALID_STATE;
    xSemaphoreTakeRecursive(s_mx, portMAX_DELAY);
    esp_err_t e = esp_vfs_fat_sdcard_format(LC_SD_MOUNT, s_card);
    if (e == ESP_OK) {
        lc_mkdir_p(LC_DIR_REC);
        lc_mkdir_p(LC_DIR_EVT);
        lc_mkdir_p(LC_DIR_SNAP);
        lc_mkdir_p(LC_DIR_SYS);
        update_stats();
    }
    xSemaphoreGiveRecursive(s_mx);
    return e;
}
