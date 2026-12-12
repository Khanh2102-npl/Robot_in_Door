/*
 * Door Node provisioning store (xem provision_store.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "provision_store.h"

#include <string.h>

#include "esp_log.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

#include "protocol.h"

#define TAG          "DOOR_PROV"
#define NVS_NS       "prov"
#define KEY_KP       "kp_rec"
#define KEY_KD       "kd_rec"

/* kp_rec: door_id(2 LE) | key_id(4 LE) | Kp(32)  = 38 byte
 * kd_rec: version(4 LE) | Kd(32)                 = 36 byte */
#define KP_REC_LEN   (2U + 4U + PROV_KP_LEN)
#define KD_REC_LEN   (4U + PROV_KD_LEN)

static int read_blob(const char *key, uint8_t *buf, size_t expected)
{
    nvs_handle_t h;
    size_t len = expected;
    esp_err_t err;

    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) {
        return -1;                       /* namespace chưa tồn tại: coi như chưa có */
    }
    err = nvs_get_blob(h, key, buf, &len);
    nvs_close(h);
    if (err != ESP_OK || len != expected) {
        return -1;
    }
    return 0;
}

static int write_blob(const char *key, const uint8_t *buf, size_t len, bool only_if_absent)
{
    nvs_handle_t h;
    size_t existing = 0;
    int rc = PROV_ERR_STORAGE;

    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        return PROV_ERR_STORAGE;
    }
    if (only_if_absent && nvs_get_blob(h, key, NULL, &existing) == ESP_OK) {
        nvs_close(h);
        return PROV_ERR_EXISTS;
    }
    if (nvs_set_blob(h, key, buf, len) == ESP_OK && nvs_commit(h) == ESP_OK) {
        rc = PROV_OK;
    }
    nvs_close(h);
    return rc;
}

int provision_store_init(void)
{
    nvs_handle_t h;

    /* Tạo namespace nếu chưa có để các lần đọc sau không lỗi. */
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        ESP_LOGE(TAG, "Khong mo duoc NVS namespace '%s'", NVS_NS);
        return -1;
    }
    nvs_close(h);
    ESP_LOGI(TAG, "Provision store: %s Kp, Kd version=%lu",
             provision_store_has_kp() ? "CO" : "CHUA CO",
             (unsigned long)provision_store_kd_version());
    return 0;
}

bool provision_store_has_kp(void)
{
    uint8_t rec[KP_REC_LEN];
    bool ok = (read_blob(KEY_KP, rec, sizeof(rec)) == 0);

    mbedtls_platform_zeroize(rec, sizeof(rec));
    return ok;
}

int provision_store_set_kp(uint16_t door_id, uint32_t key_id, const uint8_t kp[PROV_KP_LEN])
{
    uint8_t rec[KP_REC_LEN];
    int rc;

    protocol_write_u16_le(&rec[0], door_id);
    protocol_write_u32_le(&rec[2], key_id);
    memcpy(&rec[6], kp, PROV_KP_LEN);
    rc = write_blob(KEY_KP, rec, sizeof(rec), true);
    mbedtls_platform_zeroize(rec, sizeof(rec));
    return rc;
}

int provision_store_get_kp(uint16_t *door_id, uint32_t *key_id, uint8_t kp[PROV_KP_LEN])
{
    uint8_t rec[KP_REC_LEN];

    if (read_blob(KEY_KP, rec, sizeof(rec)) != 0) {
        return PROV_ERR_NO_KP;
    }
    if (door_id != NULL) {
        *door_id = protocol_read_u16_le(&rec[0]);
    }
    if (key_id != NULL) {
        *key_id = protocol_read_u32_le(&rec[2]);
    }
    if (kp != NULL) {
        memcpy(kp, &rec[6], PROV_KP_LEN);
    }
    mbedtls_platform_zeroize(rec, sizeof(rec));
    return PROV_OK;
}

int provision_store_compute_kcv(uint8_t out[PROV_KCV_LEN])
{
    uint8_t kp[PROV_KP_LEN];
    uint8_t msg[5] = { 'K', 'C', 'V', 0, 0 };
    uint8_t mac[32];
    uint16_t door_id;
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    int rc;

    if (provision_store_get_kp(&door_id, NULL, kp) != PROV_OK) {
        return PROV_ERR_NO_KP;
    }
    protocol_write_u16_le(&msg[3], door_id);
    rc = (md != NULL) ? mbedtls_md_hmac(md, kp, sizeof(kp), msg, sizeof(msg), mac) : -1;
    mbedtls_platform_zeroize(kp, sizeof(kp));
    if (rc != 0) {
        return PROV_ERR_STORAGE;
    }
    memcpy(out, mac, PROV_KCV_LEN);
    return PROV_OK;
}

int provision_store_set_kd(uint32_t version, const uint8_t kd[PROV_KD_LEN])
{
    uint8_t rec[KD_REC_LEN];
    int rc;

    protocol_write_u32_le(&rec[0], version);
    memcpy(&rec[4], kd, PROV_KD_LEN);
    rc = write_blob(KEY_KD, rec, sizeof(rec), false);
    mbedtls_platform_zeroize(rec, sizeof(rec));
    return rc;
}

bool provision_store_get_kd(uint32_t *version, uint8_t kd[PROV_KD_LEN])
{
    uint8_t rec[KD_REC_LEN];

    if (read_blob(KEY_KD, rec, sizeof(rec)) != 0) {
        return false;
    }
    if (version != NULL) {
        *version = protocol_read_u32_le(&rec[0]);
    }
    if (kd != NULL) {
        memcpy(kd, &rec[4], PROV_KD_LEN);
    }
    mbedtls_platform_zeroize(rec, sizeof(rec));
    return true;
}

uint32_t provision_store_kd_version(void)
{
    uint32_t version = 0U;

    return provision_store_get_kd(&version, NULL) ? version : 0U;
}

int provision_store_erase(void)
{
    nvs_handle_t h;
    int rc = PROV_OK;
    esp_err_t e1, e2;

    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        return PROV_ERR_STORAGE;
    }
    e1 = nvs_erase_key(h, KEY_KP);
    e2 = nvs_erase_key(h, KEY_KD);
    if ((e1 != ESP_OK && e1 != ESP_ERR_NVS_NOT_FOUND) ||
        (e2 != ESP_OK && e2 != ESP_ERR_NVS_NOT_FOUND) ||
        nvs_commit(h) != ESP_OK) {
        rc = PROV_ERR_STORAGE;
    }
    nvs_close(h);
    return rc;
}