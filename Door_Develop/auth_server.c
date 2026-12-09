/*
 * Door Node authentication / access control (xem auth_server.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "auth_server.h"

#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "mbedtls/md.h"

#define TAG "DOOR_AUTH"

typedef struct {
    bool used;
    uint16_t robot_id;
    uint8_t key[DOOR_KEY_LEN];
    uint8_t permissions;
} robot_acl_entry_t;

/* Phiên của từng kết nối BLE. */
typedef struct {
    bool used;
    uint16_t conn_handle;
    uint32_t connect_ms;            /* thời điểm kết nối, để tính hết hạn xác thực */
    bool expiry_reported;           /* đã báo hết hạn một lần */
    bool authenticated;
    uint16_t robot_id;
    bool challenge_valid;
    uint32_t challenge_session_id;
    uint8_t challenge_nonce[DOOR_NONCE_LEN];
} auth_session_t;

static robot_acl_entry_t robot_acl[DOOR_MAX_ROBOTS];
static door_access_mode_t access_mode = DOOR_ACCESS_PRIVATE;
static uint16_t node_door_id;
static bool initialized;

static auth_session_t sessions[DOOR_MAX_CONNECTIONS];
static portMUX_TYPE session_lock = portMUX_INITIALIZER_UNLOCKED;

/* -------------------------------------------------------------------------- */
/* Helpers nội bộ                                                             */
/* -------------------------------------------------------------------------- */
static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

/* Chỉ gọi khi đã giữ session_lock. */
static auth_session_t *find_session_locked(uint16_t conn_handle)
{
    for (int i = 0; i < (int)DOOR_MAX_CONNECTIONS; ++i) {
        if (sessions[i].used && sessions[i].conn_handle == conn_handle) {
            return &sessions[i];
        }
    }
    return NULL;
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
                               uint32_t session_id, const uint8_t nonce[DOOR_NONCE_LEN],
                               uint8_t output[DOOR_HMAC_LEN])
{
    uint8_t input[DOOR_AUTH_INPUT_LEN];
    const mbedtls_md_info_t *md_info;

    protocol_build_auth_input(input, robot_id, node_door_id, session_id, nonce);

    md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md_info == NULL) {
        return -1;
    }
    return mbedtls_md_hmac(md_info, key, DOOR_KEY_LEN, input, sizeof(input), output);
}

/* Mọi lần xác thực thất bại đều hủy challenge của kết nối này: Robot phải đọc
 * Challenge mới mới được thử lại, tránh thử nhiều HMAC trên cùng một nonce. */
static door_error_t auth_fail(uint16_t conn_handle, door_error_t error)
{
    auth_session_t *s;

    portENTER_CRITICAL(&session_lock);
    s = find_session_locked(conn_handle);
    if (s != NULL) {
        s->authenticated = false;
        s->robot_id = 0U;
        s->challenge_valid = false;
    }
    portEXIT_CRITICAL(&session_lock);
    return error;
}

static void revoke_all_sessions(void)
{
    portENTER_CRITICAL(&session_lock);
    for (int i = 0; i < (int)DOOR_MAX_CONNECTIONS; ++i) {
        sessions[i].authenticated = false;
        sessions[i].robot_id = 0U;
    }
    portEXIT_CRITICAL(&session_lock);
}

/* -------------------------------------------------------------------------- */
/* Khởi tạo và vòng đời kết nối                                               */
/* -------------------------------------------------------------------------- */
void auth_init(uint16_t door_id)
{
    memset(robot_acl, 0, sizeof(robot_acl));
    memset(sessions, 0, sizeof(sessions));
    access_mode = DOOR_ACCESS_PRIVATE;
    node_door_id = door_id;
    initialized = true;
}

int auth_on_connect(uint16_t conn_handle)
{
    auth_session_t *s;
    int rc = -1;

    portENTER_CRITICAL(&session_lock);
    s = find_session_locked(conn_handle);
    if (s == NULL) {
        for (int i = 0; i < (int)DOOR_MAX_CONNECTIONS; ++i) {
            if (!sessions[i].used) {
                s = &sessions[i];
                break;
            }
        }
    }
    if (s != NULL) {
        memset(s, 0, sizeof(*s));
        s->used = true;
        s->conn_handle = conn_handle;
        s->connect_ms = now_ms();
        rc = 0;
    }
    portEXIT_CRITICAL(&session_lock);
    return rc;
}

void auth_on_disconnect(uint16_t conn_handle)
{
    auth_session_t *s;

    portENTER_CRITICAL(&session_lock);
    s = find_session_locked(conn_handle);
    if (s != NULL) {
        memset(s, 0, sizeof(*s));
    }
    portEXIT_CRITICAL(&session_lock);
}

/* -------------------------------------------------------------------------- */
/* Challenge - response                                                       */
/* -------------------------------------------------------------------------- */
int auth_generate_challenge(uint16_t conn_handle, uint32_t *session_id,
                            uint8_t nonce[DOOR_NONCE_LEN])
{
    uint32_t id = esp_random();
    uint8_t n[DOOR_NONCE_LEN];
    auth_session_t *s;

    if (id == 0U) {
        id = 1U;
    }
    esp_fill_random(n, sizeof(n));

    portENTER_CRITICAL(&session_lock);
    s = find_session_locked(conn_handle);
    if (s != NULL) {
        s->challenge_session_id = id;
        memcpy(s->challenge_nonce, n, DOOR_NONCE_LEN);
        s->challenge_valid = true;
    }
    portEXIT_CRITICAL(&session_lock);
    if (s == NULL) {
        return -1;
    }

    *session_id = id;
    memcpy(nonce, n, DOOR_NONCE_LEN);
    return 0;
}

door_error_t auth_verify_response(uint16_t conn_handle, uint16_t robot_id,
                                  uint32_t session_id,
                                  const uint8_t hmac[DOOR_HMAC_LEN],
                                  uint16_t *replaced_conn)
{
    uint8_t expected_hmac[DOOR_HMAC_LEN];
    uint8_t nonce[DOOR_NONCE_LEN] = {0};
    uint32_t expected_session_id = 0U;
    bool challenge_valid = false;
    auth_session_t *s;
    int acl_index;

    if (replaced_conn != NULL) {
        *replaced_conn = AUTH_CONN_NONE;
    }
    if (!initialized || hmac == NULL) {
        return DOOR_ERR_INTERNAL;
    }

    /* Chụp challenge của kết nối này rồi tính HMAC ngoài critical section. */
    portENTER_CRITICAL(&session_lock);
    s = find_session_locked(conn_handle);
    if (s != NULL) {
        challenge_valid = s->challenge_valid;
        expected_session_id = s->challenge_session_id;
        memcpy(nonce, s->challenge_nonce, DOOR_NONCE_LEN);
    }
    portEXIT_CRITICAL(&session_lock);
    if (s == NULL) {
        return DOOR_ERR_INTERNAL;
    }
    if (!challenge_valid) {
        return DOOR_ERR_INVALID;
    }

    if (session_id != expected_session_id || robot_id == 0U) {
        return auth_fail(conn_handle, DOOR_ERR_AUTH);
    }

    if (access_mode == DOOR_ACCESS_PRIVATE) {
        acl_index = find_robot(robot_id);
        if (acl_index < 0) {
            return auth_fail(conn_handle, DOOR_ERR_PERMISSION);
        }
        if (calculate_auth_hmac(robot_acl[acl_index].key, robot_id, session_id,
                                nonce, expected_hmac) != 0 ||
            !hmac_equal(expected_hmac, hmac, DOOR_HMAC_LEN)) {
            return auth_fail(conn_handle, DOOR_ERR_AUTH);
        }
    }

    portENTER_CRITICAL(&session_lock);
    s = find_session_locked(conn_handle);
    if (s != NULL) {
        /* Mỗi robot_id chỉ xác thực trên một kết nối: thu hồi kết nối cũ. */
        for (int i = 0; i < (int)DOOR_MAX_CONNECTIONS; ++i) {
            auth_session_t *o = &sessions[i];
            if (o != s && o->used && o->authenticated && o->robot_id == robot_id) {
                o->authenticated = false;
                o->robot_id = 0U;
                if (replaced_conn != NULL) {
                    *replaced_conn = o->conn_handle;
                }
            }
        }
        s->authenticated = true;
        s->robot_id = robot_id;
        s->challenge_valid = false;
    }
    portEXIT_CRITICAL(&session_lock);
    if (s == NULL) {
        return DOOR_ERR_INTERNAL;
    }

    ESP_LOGI(TAG, "Robot 0x%04X da xac thuc tren conn=%u", robot_id, (unsigned)conn_handle);
    return DOOR_ERR_NONE;
}

/* -------------------------------------------------------------------------- */
/* Truy vấn                                                                   */
/* -------------------------------------------------------------------------- */
uint16_t auth_get_robot_id(uint16_t conn_handle)
{
    uint16_t id = 0U;
    auth_session_t *s;

    portENTER_CRITICAL(&session_lock);
    s = find_session_locked(conn_handle);
    if (s != NULL && s->authenticated) {
        id = s->robot_id;
    }
    portEXIT_CRITICAL(&session_lock);
    return id;
}

bool auth_is_authenticated(uint16_t conn_handle, uint16_t robot_id)
{
    uint16_t id = auth_get_robot_id(conn_handle);

    return id != 0U && id == robot_id;
}

uint16_t auth_find_conn(uint16_t robot_id)
{
    uint16_t conn = AUTH_CONN_NONE;

    if (robot_id == 0U) {
        return conn;
    }
    portENTER_CRITICAL(&session_lock);
    for (int i = 0; i < (int)DOOR_MAX_CONNECTIONS; ++i) {
        if (sessions[i].used && sessions[i].authenticated &&
            sessions[i].robot_id == robot_id) {
            conn = sessions[i].conn_handle;
            break;
        }
    }
    portEXIT_CRITICAL(&session_lock);
    return conn;
}

uint8_t auth_list_authenticated(uint16_t conns[DOOR_MAX_CONNECTIONS])
{
    uint8_t count = 0U;

    portENTER_CRITICAL(&session_lock);
    for (int i = 0; i < (int)DOOR_MAX_CONNECTIONS; ++i) {
        if (sessions[i].used && sessions[i].authenticated) {
            conns[count++] = sessions[i].conn_handle;
        }
    }
    portEXIT_CRITICAL(&session_lock);
    return count;
}

uint8_t auth_list_expired(uint32_t timeout_ms, uint16_t conns[DOOR_MAX_CONNECTIONS])
{
    uint8_t count = 0U;
    const uint32_t now = now_ms();

    portENTER_CRITICAL(&session_lock);
    for (int i = 0; i < (int)DOOR_MAX_CONNECTIONS; ++i) {
        auth_session_t *s = &sessions[i];

        if (s->used && !s->authenticated && !s->expiry_reported &&
            (uint32_t)(now - s->connect_ms) >= timeout_ms) {
            s->expiry_reported = true;
            conns[count++] = s->conn_handle;
        }
    }
    portEXIT_CRITICAL(&session_lock);
    return count;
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
        revoke_all_sessions();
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
    revoke_all_sessions();
}
