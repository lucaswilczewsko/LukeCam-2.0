#include "lc_tls.h"
#include "lc_config.h"
#include <stdio.h>
#include <stdlib.h>
#include "esp_random.h"
#include "mbedtls/pk.h"
#include "mbedtls/ecp.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/sha256.h"
#include "mbedtls/pem.h"
#include "mbedtls/base64.h"

static const char *TAG = "tls";

#define PEM_MAX 2048
static char *s_cert, *s_key;
static char s_fp[96];

static int rng(void *ctx, unsigned char *buf, size_t len)
{
    (void)ctx;
    esp_fill_random(buf, len);
    return 0;
}

static void compute_fp(void)
{
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    if (mbedtls_x509_crt_parse(&crt, (const unsigned char *)s_cert, strlen(s_cert) + 1) == 0) {
        uint8_t h[32];
        mbedtls_sha256(crt.raw.p, crt.raw.len, h, 0);
        char *p = s_fp;
        for (int i = 0; i < 32; i++) p += sprintf(p, "%02X%s", h[i], i < 31 ? ":" : "");
    }
    mbedtls_x509_crt_free(&crt);
}

static esp_err_t generate(void)
{
    int ret;
    mbedtls_pk_context key;
    mbedtls_x509write_cert crt;
    mbedtls_pk_init(&key);
    mbedtls_x509write_crt_init(&crt);
    ESP_LOGI(TAG, "generating ECDSA P-256 device key and certificate...");

    ret = mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if (!ret) ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key), rng, NULL);
    if (ret) goto fail;

    char subj[96];
    snprintf(subj, sizeof(subj), "CN=%s.local,O=LukeCam,OU=Device", g_cfg.hostname);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &key);
    mbedtls_x509write_crt_set_issuer_key(&crt, &key);
    if ((ret = mbedtls_x509write_crt_set_subject_name(&crt, subj))) goto fail;
    if ((ret = mbedtls_x509write_crt_set_issuer_name(&crt, subj))) goto fail;
    uint8_t serial[16];
    esp_fill_random(serial, sizeof(serial));
    serial[0] &= 0x7f;
    if ((ret = mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial)))) goto fail;
    if ((ret = mbedtls_x509write_crt_set_validity(&crt, "20250101000000", "20451231235959"))) goto fail;
    mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1);
    mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE | MBEDTLS_X509_KU_KEY_AGREEMENT);
    mbedtls_x509write_crt_set_ns_cert_type(&crt, MBEDTLS_X509_NS_CERT_TYPE_SSL_SERVER);
    {
        char dns1[48], dns2[48];
        snprintf(dns1, sizeof(dns1), "%s.local", g_cfg.hostname);
        snprintf(dns2, sizeof(dns2), "%s", g_cfg.hostname);
        mbedtls_x509_san_list n2 = {.node = {.type = MBEDTLS_X509_SAN_DNS_NAME,
                                             .san.unstructured_name = {.p = (unsigned char *)dns2, .len = strlen(dns2)}},
                                    .next = NULL};
        mbedtls_x509_san_list n1 = {.node = {.type = MBEDTLS_X509_SAN_DNS_NAME,
                                             .san.unstructured_name = {.p = (unsigned char *)dns1, .len = strlen(dns1)}},
                                    .next = &n2};
        mbedtls_x509write_crt_set_subject_alternative_name(&crt, &n1);
    }

    s_cert = calloc(1, PEM_MAX);
    s_key = calloc(1, PEM_MAX);
    if (!s_cert || !s_key) { ret = -1; goto fail; }
    if ((ret = mbedtls_x509write_crt_pem(&crt, (unsigned char *)s_cert, PEM_MAX, rng, NULL))) goto fail;
    if ((ret = mbedtls_pk_write_key_pem(&key, (unsigned char *)s_key, PEM_MAX))) goto fail;

    lc_nvs_set_str("tls_cert", s_cert);
    lc_nvs_set_str("tls_key", s_key);
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&key);
    ESP_LOGI(TAG, "certificate generated");
    return ESP_OK;
fail:
    ESP_LOGE(TAG, "certificate generation failed: -0x%04x", -ret);
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&key);
    return ESP_FAIL;
}

esp_err_t lc_tls_init(void)
{
    free(s_cert);
    free(s_key);
    s_cert = calloc(1, PEM_MAX);
    s_key = calloc(1, PEM_MAX);
    if (!s_cert || !s_key) return ESP_ERR_NO_MEM;
    if (lc_nvs_get_str("tls_cert", s_cert, PEM_MAX) != ESP_OK || lc_nvs_get_str("tls_key", s_key, PEM_MAX) != ESP_OK ||
        strlen(s_cert) < 100 || strlen(s_key) < 100) {
        free(s_cert);
        free(s_key);
        s_cert = s_key = NULL;
        if (generate() != ESP_OK) return ESP_FAIL;
    }
    compute_fp();
    ESP_LOGI(TAG, "HTTPS certificate SHA-256 fingerprint: %s", s_fp);
    return ESP_OK;
}

const char *lc_tls_cert_pem(void) { return s_cert; }
const char *lc_tls_key_pem(void) { return s_key; }
const char *lc_tls_fingerprint(void) { return s_fp; }

esp_err_t lc_tls_reset(void)
{
    lc_nvs_set_str("tls_cert", "");
    return lc_nvs_set_str("tls_key", "");
}
