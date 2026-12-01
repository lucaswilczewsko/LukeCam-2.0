#pragma once
#include "lc_common.h"
#include "esp_http_server.h"

#define LC_OTA_TRAILER_LEN 128
#define LC_OTA_MAGIC       "LCSIGv1"

/* Streams a signed firmware upload into the inactive OTA slot.
 * The image is only made bootable if the ECDSA-P256 signature verifies,
 * the project name matches and the version is not older than the running one. */
esp_err_t lc_ota_handle_upload(httpd_req_t *req, char *msg, size_t msglen);
/* Marks the running image valid (cancels rollback). */
void lc_ota_mark_valid(void);
const char *lc_ota_running_version(void);
bool lc_ota_pending_verify(void);
