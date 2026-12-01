#include "lc_ota.h"
#include "lc_audit.h"
#include <stdio.h>
#include <stdlib.h>
#include "esp_ota_ops.h"
#include "esp_app_desc.h"
#include "esp_app_format.h"
#include "esp_heap_caps.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

static const char *TAG = "ota";

extern const char fw_pub_pem_start[] asm("_binary_fw_sign_pub_pem_start");
extern const char fw_pub_pem_end[] asm("_binary_fw_sign_pub_pem_end");

static bool s_pending;

const char *lc_ota_running_version(void) { return esp_app_get_description()->version; }
bool lc_ota_pending_verify(void) { return s_pending; }

void lc_ota_mark_valid(void)
{
    const esp_partition_t *run = esp_ota_get_running_partition();
    esp_ota_img_states_t st;
    if (esp_ota_get_state_partition(run, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY) {
        s_pending = true;
        if (esp_ota_mark_app_valid_cancel_rollback() == ESP_OK) {
            s_pending = false;
            lc_audit(LC_AUD_INFO, NULL, NULL, "firmware %s passed self-test, marked valid", lc_ota_running_version());
        }
    }
}

/* returns <0, 0, >0 like strcmp for "X.Y.Z" */
static int vercmp(const char *a, const char *b)
{
    int a1 = 0, a2 = 0, a3 = 0, b1 = 0, b2 = 0, b3 = 0;
    sscanf(a, "%d.%d.%d", &a1, &a2, &a3);
    sscanf(b, "%d.%d.%d", &b1, &b2, &b3);
    if (a1 != b1) return a1 - b1;
    if (a2 != b2) return a2 - b2;
    return a3 - b3;
}

static int verify_sig(const uint8_t hash[32], const uint8_t *sig, size_t siglen)
{
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    int r = mbedtls_pk_parse_public_key(&pk, (const unsigned char *)fw_pub_pem_start,
                                        fw_pub_pem_end - fw_pub_pem_start);
    if (r == 0) r = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, 32, sig, siglen);
    mbedtls_pk_free(&pk);
    return r;
}

#define FAIL(...) do { snprintf(msg, msglen, __VA_ARGS__); goto fail; } while (0)

esp_err_t lc_ota_handle_upload(httpd_req_t *req, char *msg, size_t msglen)
{
    const size_t total = req->content_len;
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    esp_ota_handle_t h = 0;
    bool begun = false;
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    uint8_t *buf = heap_caps_malloc(4096, MALLOC_CAP_INTERNAL);
    uint8_t trailer[LC_OTA_TRAILER_LEN];
    size_t got = 0, tpos = 0;

    if (!buf) FAIL("out of memory");
    if (!part) FAIL("no OTA partition");
    if (total < 64 * 1024 + LC_OTA_TRAILER_LEN || total > part->size + LC_OTA_TRAILER_LEN)
        FAIL("invalid firmware size");
    const size_t img_len = total - LC_OTA_TRAILER_LEN;
    mbedtls_sha256_starts(&sha, 0);

    while (got < total) {
        size_t want = total - got > 4096 ? 4096 : total - got;
        int r = httpd_req_recv(req, (char *)buf, want);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) continue;
        if (r <= 0) FAIL("upload interrupted");
        /* split between image and trailer */
        size_t img_part = 0;
        if (got < img_len) img_part = (got + r <= img_len) ? (size_t)r : img_len - got;
        if (img_part) {
            if (!begun) {
                /* first chunk must contain the app descriptor */
                const size_t off = sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t);
                if (img_part < off + sizeof(esp_app_desc_t) || buf[0] != ESP_IMAGE_HEADER_MAGIC)
                    FAIL("not an ESP32 application image");
                esp_app_desc_t d;
                memcpy(&d, buf + off, sizeof(d));
                if (d.magic_word != ESP_APP_DESC_MAGIC_WORD) FAIL("missing application descriptor");
                const esp_app_desc_t *cur = esp_app_get_description();
                if (strncmp(d.project_name, cur->project_name, sizeof(d.project_name)) != 0)
                    FAIL("image is for a different product (%.32s)", d.project_name);
                if (vercmp(d.version, cur->version) < 0)
                    FAIL("downgrade refused: %.32s is older than %s", d.version, cur->version);
                if (esp_ota_begin(part, img_len, &h) != ESP_OK) FAIL("cannot start OTA");
                begun = true;
                ESP_LOGI(TAG, "receiving firmware %.32s (%u bytes) -> %s", d.version, (unsigned)img_len, part->label);
            }
            mbedtls_sha256_update(&sha, buf, img_part);
            if (esp_ota_write(h, buf, img_part) != ESP_OK) FAIL("flash write failed");
        }
        if ((size_t)r > img_part) {
            size_t tl = r - img_part;
            if (tpos + tl > sizeof(trailer)) FAIL("bad trailer");
            memcpy(trailer + tpos, buf + img_part, tl);
            tpos += tl;
        }
        got += r;
    }
    if (tpos != LC_OTA_TRAILER_LEN) FAIL("signature block missing");

    uint8_t hash[32];
    mbedtls_sha256_finish(&sha, hash);
    if (memcmp(trailer, LC_OTA_MAGIC, 8) != 0) FAIL("firmware is not signed (use tools/sign_firmware.py)");
    uint32_t tlen = trailer[8] | (trailer[9] << 8) | (trailer[10] << 16) | ((uint32_t)trailer[11] << 24);
    if (tlen != img_len) FAIL("signature length mismatch");
    if (memcmp(trailer + 12, hash, 32) != 0) FAIL("image hash mismatch (corrupted upload)");
    uint8_t siglen = trailer[44];
    if (siglen < 8 || siglen > 72) FAIL("bad signature block");
    int vr = verify_sig(hash, trailer + 45, siglen);
    if (vr != 0) FAIL("SIGNATURE INVALID - firmware rejected");

    if (esp_ota_end(h) != ESP_OK) { begun = false; FAIL("image validation failed"); }
    begun = false;
    if (esp_ota_set_boot_partition(part) != ESP_OK) FAIL("cannot set boot partition");
    snprintf(msg, msglen, "firmware verified and installed to %s", part->label);
    mbedtls_sha256_free(&sha);
    free(buf);
    return ESP_OK;

fail:
    ESP_LOGE(TAG, "%s", msg);
    if (begun) esp_ota_abort(h);
    mbedtls_sha256_free(&sha);
    free(buf);
    return ESP_FAIL;
}
