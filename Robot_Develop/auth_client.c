/*
 * Robot authentication client (xem auth_client.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "auth_client.h"

#include <string.h>

#include "esp_log.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#include "gatt_client.h"

#define TAG "ROBOT_AUTH"

static uint16_t my_robot_id;
static uint8_t  door_key[DOOR_KEY_LEN];
static bool     key_ready;

static struct {
    bool active;
    uint16_t conn;
    uint16_t door_id;
    auth_client_done_cb_t cb;
} session;

/* --------Helpers-------- */
static void finish(bool accepted, door_error_t error)
{
    auth_client_done_cb_t cb = session.cb;
    uint16_t conn = session.conn;

    if (!session.active) {
        return;
    }
    session.active = false;
    session.cb = NULL;
    ESP_LOGI(TAG, "Xac thuc %s (error=%u)", accepted ? "THANH CONG" : "THAT BAI",
             (unsigned)error);
    if (cb != NULL) {
        cb(conn, accepted, error);
    }
}

void auth_client_init(uint16_t robot_id, const uint8_t key[DOOR_KEY_LEN])
{
    my_robot_id = robot_id;
    if (key != NULL) {
        memcpy(door_key, key, DOOR_KEY_LEN);
        key_ready = true;
    } else {
        mbedtls_platform_zeroize(door_key, sizeof(door_key));
        key_ready = false;
    }
    memset(&session, 0, sizeof(session));
}

void auth_client_set_key(const uint8_t key[DOOR_KEY_LEN])
{
    if (key == NULL) {
        return;
    }
    memcpy(door_key, key, DOOR_KEY_LEN);
    key_ready = true;
}

/* HMAC input do protocol_build_auth_input() dựng, giống hệt phía Door Node:
 * robot_id (LE16) + door_id (LE16) + nonce (16) + session_id (LE32). */
int auth_client_compute_hmac(const auth_challenge_t *challenge, uint8_t out[DOOR_HMAC_LEN])
{
    uint8_t input[DOOR_AUTH_INPUT_LEN];
    const mbedtls_md_info_t *md_info;

    if (!key_ready || challenge == NULL || out == NULL) {
        return -1;
    }
    protocol_build_auth_input(input, my_robot_id, challenge->door_id,
                              challenge->session_id, challenge->nonce);

    md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md_info == NULL) {
        return -1;
    }
    return mbedtls_md_hmac(md_info, door_key, DOOR_KEY_LEN, input, sizeof(input), out);
}

/* --------Các bước của handshake-------- */
static void on_auth_written(uint16_t conn_handle, int status, void *arg)
{
    (void)conn_handle;
    (void)arg;

    /* AUTH_RESULT được Door Node gửi bằng notify ngay trong lúc xử lý lệnh ghi,
     * có thể đến TRƯỚC phản hồi ghi; khi đó session đã kết thúc và finish() bỏ qua. */
    if (status != 0 && session.active) {
        /* Door Node trả ATT error: thường là Auth Response ghi mà chưa có
         * challenge hợp lệ. */
        ESP_LOGE(TAG, "Ghi Auth Response bi tu choi; status=%d", status);
        finish(false, DOOR_ERR_INVALID);
    }
}

static void on_challenge_read(uint16_t conn_handle, int status,
                              const uint8_t *data, uint16_t len, void *arg)
{
    auth_challenge_t challenge;
    uint8_t hmac[DOOR_HMAC_LEN];
    uint8_t packet[AUTH_RESPONSE_LEN];
    int rc;

    (void)arg;
    if (!session.active) {
        return;
    }
    if (status != 0) {
        ESP_LOGE(TAG, "Doc Auth Challenge that bai; status=%d", status);
        finish(false, DOOR_ERR_INVALID);
        return;
    }
    if (protocol_parse_challenge(data, len, &challenge) != DOOR_ERR_NONE) {
        ESP_LOGE(TAG, "Auth Challenge sai dinh dang (len=%u)", (unsigned)len);
        finish(false, DOOR_ERR_INVALID);
        return;
    }
    if (challenge.door_id != session.door_id) {
        ESP_LOGE(TAG, "Challenge tu door 0x%04X, mong doi 0x%04X",
                 (unsigned)challenge.door_id, (unsigned)session.door_id);
        finish(false, DOOR_ERR_INVALID);
        return;
    }

    if (auth_client_compute_hmac(&challenge, hmac) != 0) {
        ESP_LOGE(TAG, "Khong tinh duoc HMAC");
        finish(false, DOOR_ERR_INTERNAL);
        return;
    }
    protocol_build_auth_response(packet, my_robot_id, challenge.session_id, hmac);
    mbedtls_platform_zeroize(hmac, sizeof(hmac));

    rc = gatt_client_write_auth_response(conn_handle, packet, sizeof(packet),
                                         on_auth_written, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "Khong gui duoc Auth Response; rc=%d", rc);
        finish(false, DOOR_ERR_INTERNAL);
    }
}

int auth_client_start(uint16_t conn_handle, uint16_t door_id, auth_client_done_cb_t cb)
{
    int rc;

    if (!key_ready) {
        ESP_LOGE(TAG, "Chua co khoa (auth_client_init / auth_client_set_key)");
        return -1;
    }
    session.active = true;
    session.conn = conn_handle;
    session.door_id = door_id;
    session.cb = cb;

    rc = gatt_client_read_challenge(conn_handle, on_challenge_read, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "Khong doc duoc Auth Challenge; rc=%d", rc);
        session.active = false;
        session.cb = NULL;
    }
    return rc;
}

void auth_client_on_result(const door_response_t *response)
{
    if (response == NULL || response->msg_type != DOOR_MSG_AUTH_RESULT || !session.active) {
        return;
    }
    /* status: 1 = chấp nhận, 0 = từ chối (khác quy ước của ACK/RESULT). */
    if (response->status == 1U) {
        finish(true, DOOR_ERR_NONE);
    } else {
        finish(false, (door_error_t)response->error_code);
    }
}

void auth_client_abort(void)
{
    session.active = false;
    session.cb = NULL;
}