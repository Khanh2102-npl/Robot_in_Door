/*
 * Door Node authentication / access control (xem auth_server.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "auth_server.h"

#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "mbedtls/md.h"

#define TAG "DOOR_AUTH"

typedef struct {
    bool used;
    uint16_t robot_id;
    uint8_t key[DOOR_KEY_LEN];
    uint8_t permissions;
} robot_acl_entry_t;

static robot_acl_entry_t robot_acl[DOOR_MAX_ROBOTS];
static door_access_mode_t access_mode = DOOR_ACCESS_PRIVATE;
static uint16_t node_door_id;
static bool initialized;

/* Phiên xác thực của kết nối hiện tại */
static uint16_t authenticated_robot_id;
static bool robot_authenticated;

/* Challenge đang chờ Robot trả lời */
static uint32_t challenge_session_id;
static uint8_t challenge_nonce[DOOR_NONCE_LEN];
static bool challenge_valid;

/* -------------------------------------------------------------------------- */
/* Helpers nội bộ                                                             */
/* -------------------------------------------------------------------------- */
static void reset_session(void)
{
    robot_authenticated = false;
    authenticated_robot_id = 0U;
    challenge_valid = false;
}

static int find_robot(uint16_t robot_id)
{
    for (int i = 0; i < (int)DOOR_MAX_ROBOTS; ++i) {
        if (robot_acl[i].used && robot_acl[i].robot_id == robot_id) {
            return i;
        }
    }
    return -1;
}

static uint8_t permission_for_action(door_action_t action)
{
    return action == DOOR_ACTION_OPEN ? DOOR_PERMISSION_OPEN :
           action == DOOR_ACTION_CLOSE ? DOOR_PERMISSION_CLOSE : 0U;
}

/* So sánh thời gian không phụ thuộc vị trí byte khác nhau đầu tiên. */
static bool hmac_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0U;
    for (size_t i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

/* HMAC input do protocol_build_auth_input() dựng:
 * Robot ID (LE16) + Door ID (LE16) + Nonce (16) + Session ID (LE32). */
static int calculate_auth_hmac(const uint8_t key[DOOR_KEY_LEN], uint16_t robot_id,
                               uint32_t session_id, uint8_t output[DOOR_HMAC_LEN])
{
    uint8_t input[DOOR_AUTH_INPUT_LEN];
    const mbedtls_md_info_t *md_info;

    protocol_build_auth_input(input, robot_id, node_door_id,
                              session_id, challenge_nonce);

    md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md_info == NULL) {
        return -1;
    }

    return mbedtls_md_hmac(md_info, key, DOOR_KEY_LEN,
                           input, sizeof(input), output);
}

/* Mọi lần xác thực thất bại đều hủy challenge: Robot phải đọc Challenge mới
 * mới được thử lại, tránh thử nhiều HMAC trên cùng một nonce. */
static door_error_t auth_fail(door_error_t error)
{
    robot_authenticated = false;
    challenge_valid = false;
    return error;
}

/* -------------------------------------------------------------------------- */
/* Khởi tạo và vòng đời kết nối                                               */
/* -------------------------------------------------------------------------- */
void auth_init(uint16_t door_id)
{
    memset(robot_acl, 0, sizeof(robot_acl));
    access_mode = DOOR_ACCESS_PRIVATE;
    node_door_id = door_id;
    reset_session();
    initialized = true;
}

void auth_on_connect(void)
{
    reset_session();
}

void auth_on_disconnect(void)
{
    reset_session();
}

/* -------------------------------------------------------------------------- */
/* Challenge - response                                                       */
/* -------------------------------------------------------------------------- */
void auth_generate_challenge(uint32_t *session_id, uint8_t nonce[DOOR_NONCE_LEN])
{
    challenge_session_id = esp_random();
    if (challenge_session_id == 0U) {
        challenge_session_id = 1U;
    }
    esp_fill_random(challenge_nonce, sizeof(challenge_nonce));
    challenge_valid = true;

    *session_id = challenge_session_id;
    memcpy(nonce, challenge_nonce, DOOR_NONCE_LEN);
}

door_error_t auth_verify_response(uint16_t robot_id, uint32_t session_id,
                                  const uint8_t hmac[DOOR_HMAC_LEN])
{
    uint8_t expected_hmac[DOOR_HMAC_LEN];
    int acl_index;

    if (!initialized || hmac == NULL) {
        return DOOR_ERR_INTERNAL;
    }
    if (!challenge_valid) {
        return DOOR_ERR_INVALID;
    }

    if (session_id != challenge_session_id || robot_id == 0U) {
        return auth_fail(DOOR_ERR_AUTH);
    }

    if (access_mode == DOOR_ACCESS_PRIVATE) {
        acl_index = find_robot(robot_id);
        if (acl_index < 0) {
            return auth_fail(DOOR_ERR_PERMISSION);
        }
        if (calculate_auth_hmac(robot_acl[acl_index].key, robot_id,
                                session_id, expected_hmac) != 0 ||
            !hmac_equal(expected_hmac, hmac, DOOR_HMAC_LEN)) {
            return auth_fail(DOOR_ERR_AUTH);
        }
    }

    authenticated_robot_id = robot_id;
    robot_authenticated = true;
    challenge_valid = false;
    ESP_LOGI(TAG, "Robot 0x%04X da xac thuc", robot_id);
    return DOOR_ERR_NONE;
}

/* -------------------------------------------------------------------------- */
/* Truy vấn                                                                   */
/* -------------------------------------------------------------------------- */
bool auth_is_authenticated(uint16_t robot_id)
{
    return robot_authenticated && robot_id == authenticated_robot_id;
}

bool auth_has_permission(uint16_t robot_id, door_action_t action)
{
    int acl_index;

    if (access_mode != DOOR_ACCESS_PRIVATE) {
        return true;
    }

    acl_index = find_robot(robot_id);
    if (acl_index < 0) {
        return false;
    }
    return (robot_acl[acl_index].permissions & permission_for_action(action)) != 0U;
}

/* -------------------------------------------------------------------------- */
/* Cấu hình / provisioning                                                    */
/* -------------------------------------------------------------------------- */
door_access_mode_t auth_get_mode(void)
{
    return access_mode;
}

void auth_set_mode(door_access_mode_t mode)
{
    if (mode == DOOR_ACCESS_PUBLIC || mode == DOOR_ACCESS_PRIVATE) {
        access_mode = mode;
        robot_authenticated = false;
        authenticated_robot_id = 0U;
    }
}

int auth_add_robot(uint16_t robot_id, const uint8_t key[DOOR_KEY_LEN],
                   uint8_t permission_mask)
{
    int index;

    if (robot_id == 0U || key == NULL || permission_mask == 0U) {
        return -1;
    }

    index = find_robot(robot_id);
    if (index < 0) {
        for (int i = 0; i < (int)DOOR_MAX_ROBOTS; ++i) {
            if (!robot_acl[i].used) {
                index = i;
                break;
            }
        }
    }
    if (index < 0) {
        return -1;
    }

    robot_acl[index].used = true;
    robot_acl[index].robot_id = robot_id;
    robot_acl[index].permissions = permission_mask;
    memcpy(robot_acl[index].key, key, DOOR_KEY_LEN);
    return 0;
}

void auth_clear_robots(void)
{
    memset(robot_acl, 0, sizeof(robot_acl));
    robot_authenticated = false;
    authenticated_robot_id = 0U;
}