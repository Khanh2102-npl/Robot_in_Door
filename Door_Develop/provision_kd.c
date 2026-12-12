/*
 * Door Node: nhận gói Kd (xem provision_kd.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "provision_kd.h"

#include <string.h>

#include "esp_log.h"
#include "mbedtls/gcm.h"
#include "mbedtls/platform_util.h"

#include "auth_server.h"
#include "protocol.h"
#include "provision_store.h"

#define TAG "DOOR_KD"

kd_result_t provision_kd_install(const uint8_t *pkg, size_t len, uint32_t *version_out)
{
    uint8_t kp[PROV_KP_LEN];
    uint8_t kd[PROV_KD_LEN];
    uint16_t stored_door_id;
    uint32_t stored_key_id;
    uint32_t version;
    mbedtls_gcm_context gcm;
    kd_result_t result;
    int rc;

    if (pkg == NULL || len != KD_PKG_LEN) {
        return KD_ERR_LEN;
    }
    if (pkg[0] != KD_PKG_FMT) {
        return KD_ERR_FMT;
    }
    if (provision_store_get_kp(&stored_door_id, &stored_key_id, kp) != PROV_OK) {
        return KD_ERR_NO_KP;
    }
    version = protocol_read_u32_le(&pkg[3]);

    if (protocol_read_u16_le(&pkg[1]) != stored_door_id) {
        result = KD_ERR_DOOR;
        goto out;
    }
    if (protocol_read_u32_le(&pkg[7]) != stored_key_id) {
        result = KD_ERR_KEY_ID;
        goto out;
    }

    /* Xác thực GCM TRƯỚC khi xét version: gói không xác thực được thì không
     * cho kẻ tấn công biết version nào được chấp nhận. */
    mbedtls_gcm_init(&gcm);
    rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, kp, 256);
    if (rc == 0) {
        rc = mbedtls_gcm_auth_decrypt(&gcm, PROV_KD_LEN,
                                      &pkg[11], 12,              /* nonce */
                                      pkg, KD_PKG_HDR_LEN,       /* AAD */
                                      &pkg[55], 16,              /* tag */
                                      &pkg[23], kd);             /* ciphertext -> Kd */
    }
    mbedtls_gcm_free(&gcm);
    if (rc != 0) {
        result = KD_ERR_AUTH;
        goto out;
    }

    if (version == 0U || version <= provision_store_kd_version()) {
        result = KD_ERR_REPLAY;
        goto out;
    }
    if (provision_store_set_kd(version, kd) != PROV_OK) {
        result = KD_ERR_STORE;
        goto out;
    }

    auth_set_kd(kd);
    if (version_out != NULL) {
        *version_out = version;
    }
    ESP_LOGI(TAG, "Da cai Kd version=%lu", (unsigned long)version);
    result = KD_OK;

out:
    mbedtls_platform_zeroize(kp, sizeof(kp));
    mbedtls_platform_zeroize(kd, sizeof(kd));
    return result;
}

void provision_kd_load(void)
{
    uint8_t kd[PROV_KD_LEN];
    uint32_t version;

    if (provision_store_get_kd(&version, kd)) {
        auth_set_kd(kd);
        ESP_LOGI(TAG, "Da nap Kd version=%lu tu NVS", (unsigned long)version);
    } else {
        ESP_LOGW(TAG, "Chua co Kd: dung khoa ACL (che do thu nghiem)");
    }
    mbedtls_platform_zeroize(kd, sizeof(kd));
}