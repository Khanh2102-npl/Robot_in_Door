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
#include "mbedtls/platform_util.h"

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

/* Kd của Door (cấp qua provisioning). Có Kd thì khóa của từng Robot là
 * Kr = HMAC-SHA256(Kd, "robot" | robot_id LE16), ACL chỉ còn dùng để xét quyền.
 * Truy cập bằng session_lock vì auth_set_kd được gọi từ task console. */
static uint8_t door_kd[DOOR_KEY_LEN];
static bool kd_valid;

/* Kd đời trước, chỉ giữ trong RAM (KHÔNG lưu NVS) và chỉ trong DOOR_KD_GRACE_MS
 * kể từ lúc xoay sang Kd mới, để Robot chưa kịp làm mới Kr vẫn vào được.
 * Door khởi động lại thì mất Kd cũ. */
static uint8_t prev_kd[DOOR_KEY_LEN];
static bool prev_valid;
static uint32_t prev_expire_ms;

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

/* Dẫn xuất Kr từ Kd hiện tại (previous = false) hoặc từ Kd đời trước còn trong
 * thời gian ân hạn (previous = true). Trả 0 nếu OK, -1 nếu không có Kd tương ứng
 * (chưa có, hết ân hạn) hoặc lỗi mbedTLS. */
static int derive_robot_key(uint16_t robot_id, bool previous, uint8_t out[DOOR_KEY_LEN])
{
    uint8_t kd[DOOR_KEY_LEN];
    uint8_t msg[7] = { 'r', 'o', 'b', 'o', 't',
                       (uint8_t)(robot_id & 0xFFU), (uint8_t)(robot_id >> 8) };
    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    const uint32_t now = now_ms();
    bool valid;
    int rc = -1;

    portENTER_CRITICAL(&session_lock);
    if (previous) {
        if (prev_valid && (int32_t)(now - prev_expire_ms) >= 0) {
            /* Hết ân hạn: xóa Kd cũ. */
            mbedtls_platform_zeroize(prev_kd, sizeof(prev_kd));
            prev_valid = false;
        }
        valid = prev_valid;
        if (valid) {
            memcpy(kd, prev_kd, sizeof(kd));
        }
    } else {
        valid = kd_valid;
        if (valid) {
            memcpy(kd, door_kd, sizeof(kd));
        }
    }
    portEXIT_CRITICAL(&session_lock);

    if (valid && md_info != NULL) {
        rc = mbedtls_md_hmac(md_info, kd, sizeof(kd), msg, sizeof(msg), out);
    }
    mbedtls_platform_zeroize(kd, sizeof(kd));
    return rc;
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
        uint8_t robot_key[DOOR_KEY_LEN];
        bool use_kd;
        bool matched;
        int hrc;

        acl_index = find_robot(robot_id);
        if (acl_index < 0) {
            return auth_fail(conn_handle, DOOR_ERR_PERMISSION);
        }

        portENTER_CRITICAL(&session_lock);
        use_kd = kd_valid;
        portEXIT_CRITICAL(&session_lock);

        if (use_kd) {
            /* Có Kd: thử Kr đời hiện tại; không khớp thì thử Kr của Kd đời trước
             * (nếu còn trong thời gian ân hạn). ACL chỉ dùng để xét quyền. */
            if (derive_robot_key(robot_id, false, robot_key) != 0) {
                return auth_fail(conn_handle, DOOR_ERR_INTERNAL);
            }
            hrc = calculate_auth_hmac(robot_key, robot_id, session_id, nonce, expected_hmac);
            matched = (hrc == 0) && hmac_equal(expected_hmac, hmac, DOOR_HMAC_LEN);

            if (!matched && derive_robot_key(robot_id, true, robot_key) == 0) {
                hrc = calculate_auth_hmac(robot_key, robot_id, session_id, nonce, expected_hmac);
                if (hrc == 0 && hmac_equal(expected_hmac, hmac, DOOR_HMAC_LEN)) {
                    matched = true;
                    ESP_LOGW(TAG, "Robot 0x%04X dung Kr cua Kd cu (trong thoi gian an han)",
                             robot_id);
                }
            }
        } else {
            /* Chưa có Kd: dùng khóa mẫu trong ACL (chế độ thử nghiệm). */
            hrc = calculate_auth_hmac(robot_acl[acl_index].key, robot_id, session_id,
                                      nonce, expected_hmac);
            matched = (hrc == 0) && hmac_equal(expected_hmac, hmac, DOOR_HMAC_LEN);
        }
        mbedtls_platform_zeroize(robot_key, sizeof(robot_key));
        if (!matched) {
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

/* -------------------------------------------------------------------------- */
/* Kd (khóa gốc của Door, cấp qua provisioning)                               */
/* -------------------------------------------------------------------------- */
void auth_set_kd(const uint8_t kd[DOOR_KEY_LEN])
{
    if (kd == NULL) {
        return;
    }
    portENTER_CRITICAL(&session_lock);
    if (kd_valid) {
        /* Xoay khóa: giữ Kd hiện tại làm "đời trước" trong thời gian ân hạn. */
        memcpy(prev_kd, door_kd, DOOR_KEY_LEN);
        prev_valid = true;
        prev_expire_ms = now_ms() + (uint32_t)DOOR_KD_GRACE_MS;
    }
    memcpy(door_kd, kd, DOOR_KEY_LEN);
    kd_valid = true;
    portEXIT_CRITICAL(&session_lock);
    revoke_all_sessions();      /* phiên cũ phải xác thực lại */
}

void auth_clear_kd(void)
{
    portENTER_CRITICAL(&session_lock);
    mbedtls_platform_zeroize(door_kd, sizeof(door_kd));
    mbedtls_platform_zeroize(prev_kd, sizeof(prev_kd));
    kd_valid = false;
    prev_valid = false;
    portEXIT_CRITICAL(&session_lock);
    revoke_all_sessions();
}

bool auth_has_kd(void)
{
    bool valid;

    portENTER_CRITICAL(&session_lock);
    valid = kd_valid;
    portEXIT_CRITICAL(&session_lock);
    return valid;
}