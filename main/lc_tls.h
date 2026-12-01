#pragma once
#include "lc_common.h"

/* Loads (or generates on first boot) the device TLS key + self-signed certificate.
 * Buffers are owned by the module and remain valid until lc_tls_regenerate(). */
esp_err_t lc_tls_init(void);
const char *lc_tls_cert_pem(void);
const char *lc_tls_key_pem(void);
const char *lc_tls_fingerprint(void); /* SHA-256 of DER cert, "AA:BB:..." */
/* Erases stored cert so a new one is created on next boot. */
esp_err_t lc_tls_reset(void);
