/*
 * Robot provisioning store (xem robot_store.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "robot_store.h"

#include <string.h>

#include "esp_log.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

#include "protocol.h"

#define TAG          "ROBOT_PROV"
#define NVS_NS       "rprov"
#define KEY_ID_REC   "id_rec"

/* id_rec: robot_id(2 LE) | key_id(4 LE) | Ka(32) = 38 byte */
#define ID_REC_LEN   (2U + 4U + RSTORE_KA_LEN)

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

static int write_blob_once(const char *key, const uint8_t *buf, size_t len)
{
    nvs_handle_t h;
    size_t existing = 0;
    int rc = RSTORE_ERR_STORAGE;

    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        return RSTORE_ERR_STORAGE;
    }
    if (nvs_get_blob(h, key, NULL, &existing) == ESP_OK) {
        nvs_close(h);
        return RSTORE_ERR_EXISTS;
    }
    if (nvs_set_blob(h, key, buf, len) == ESP_OK && nvs_commit(h) == ESP_OK) {
        rc = RSTORE_OK;
    }
    nvs_close(h);
    return rc;
}

int robot_store_init(void)
{
    nvs_handle_t h;

    /* Tạo namespace nếu chưa có để các lần đọc sau không lỗi. */
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        ESP_LOGE(TAG, "Khong mo duoc NVS namespace '%s'", NVS_NS);
        return -1;
    }
    nvs_close(h);
    ESP_LOGI(TAG, "Robot store: %s danh tinh", robot_store_has_identity() ? "CO" : "CHUA CO");
    return 0;
}

bool robot_store_has_identity(void)
{
    uint8_t rec[ID_REC_LEN];
    bool ok = (read_blob(KEY_ID_REC, rec, sizeof(rec)) == 0);

    mbedtls_platform_zeroize(rec, sizeof(rec));
    return ok;
}

int robot_store_set_identity(uint16_t robot_id, uint32_t key_id,
                             const uint8_t ka[RSTORE_KA_LEN])
{
    uint8_t rec[ID_REC_LEN];
    int rc;

    if (robot_id == 0U || key_id == 0U || ka == NULL) {
        return RSTORE_ERR_STORAGE;
    }
    protocol_write_u16_le(&rec[0], robot_id);
    protocol_write_u32_le(&rec[2], key_id);
    memcpy(&rec[6], ka, RSTORE_KA_LEN);
    rc = write_blob_once(KEY_ID_REC, rec, sizeof(rec));
    mbedtls_platform_zeroize(rec, sizeof(rec));
    return rc;
}

int robot_store_get_identity(uint16_t *robot_id, uint32_t *key_id,
                             uint8_t ka[RSTORE_KA_LEN])
{
    uint8_t rec[ID_REC_LEN];

    if (read_blob(KEY_ID_REC, rec, sizeof(rec)) != 0) {
        return RSTORE_ERR_NONE;
    }
    if (robot_id != NULL) {
        *robot_id = protocol_read_u16_le(&rec[0]);
    }
    if (key_id != NULL) {
        *key_id = protocol_read_u32_le(&rec[2]);
    }
    if (ka != NULL) {
        memcpy(ka, &rec[6], RSTORE_KA_LEN);
    }
    mbedtls_platform_zeroize(rec, sizeof(rec));
    return RSTORE_OK;
}

int robot_store_compute_kcv(uint8_t out[RSTORE_KCV_LEN])
{
    uint8_t ka[RSTORE_KA_LEN];
    uint8_t msg[6] = { 'R', 'K', 'C', 'V', 0, 0 };
    uint8_t mac[32];
    uint16_t robot_id;
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    int rc;

    if (robot_store_get_identity(&robot_id, NULL, ka) != RSTORE_OK) {
        return RSTORE_ERR_NONE;
    }
    protocol_write_u16_le(&msg[4], robot_id);
    rc = (md != NULL) ? mbedtls_md_hmac(md, ka, sizeof(ka), msg, sizeof(msg), mac) : -1;
    mbedtls_platform_zeroize(ka, sizeof(ka));
    if (rc != 0) {
        return RSTORE_ERR_STORAGE;
    }
    memcpy(out, mac, RSTORE_KCV_LEN);
    return RSTORE_OK;
}

int robot_store_erase(void)
{
    nvs_handle_t h;
    esp_err_t e;
    int rc = RSTORE_OK;

    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        return RSTORE_ERR_STORAGE;
    }
    e = nvs_erase_key(h, KEY_ID_REC);
    if ((e != ESP_OK && e != ESP_ERR_NVS_NOT_FOUND) || nvs_commit(h) != ESP_OK) {
        rc = RSTORE_ERR_STORAGE;
    }
    nvs_close(h);
    return rc;
}