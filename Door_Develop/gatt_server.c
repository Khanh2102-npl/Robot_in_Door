/*
 * Door Node custom GATT Server
 * ESP-IDF v5.5.5 / NimBLE / ESP32-C6
 *
 * Hỗ trợ nhiều Robot kết nối đồng thời:
 *   - Mỗi kết nối có phiên xác thực riêng (auth_server).
 *   - ACK / AUTH_RESULT / RESULT gửi riêng cho đúng kết nối của Robot liên quan.
 *   - Door Status gửi cho mọi kết nối đã xác thực, trong đó active_command_id là
 *     lệnh chờ của CHÍNH Robot nhận (0 nếu Robot đó không có lệnh chờ).
 *   - Kết nối quá DOOR_AUTH_TIMEOUT_MS mà chưa xác thực bị Door Node ngắt.
 *
 * The BLE callback validates and queues commands only. A separate door
 * control task must operate the hydraulic actuator and report real state.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "gatt_server.h"
#include "door_config.h"
#include "protocol.h"
#include "auth_server.h"
#include "door_state.h"
#include "door_control.h"
#include "gateway_link.h"
#include "provision_store.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "host/ble_hs.h"
#include "host/ble_uuid.h"
#include "os/os_mbuf.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

#define TAG                     "DOOR_GATT"

/* UUID 128-bit được tạo từ base riêng của đề tài.
 * Robot GATT Client phải sử dụng chính xác các UUID này. */
static const ble_uuid128_t door_service_uuid = BLE_UUID128_INIT(
    0x01, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);
static const ble_uuid128_t door_info_uuid = BLE_UUID128_INIT(
    0x02, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);
static const ble_uuid128_t auth_challenge_uuid = BLE_UUID128_INIT(
    0x03, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);
static const ble_uuid128_t auth_response_uuid = BLE_UUID128_INIT(
    0x04, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);
static const ble_uuid128_t command_uuid = BLE_UUID128_INIT(
    0x05, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);
static const ble_uuid128_t response_uuid = BLE_UUID128_INIT(
    0x06, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);
static const ble_uuid128_t door_status_uuid = BLE_UUID128_INIT(
    0x07, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);

/* Handles được NimBLE gán khi đăng ký service. */
static uint16_t door_info_handle;
static uint16_t auth_challenge_handle;
static uint16_t auth_response_handle;
static uint16_t command_handle;
static uint16_t response_handle;
static uint16_t door_status_handle;

/* Số thứ tự của gói Response, dùng chung cho mọi kết nối (chỉ để Robot dò
 * thứ tự/mất gói, không cần riêng từng kết nối). */
static uint16_t response_sequence;

/* Timer kiểm tra kết nối chưa xác thực quá hạn. */
static esp_timer_handle_t auth_timer;

static int gatt_svc_access(uint16_t conn_handle, uint16_t attr_handle, struct ble_gatt_access_ctxt *ctxt, void *arg);

static const struct ble_gatt_svc_def door_services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &door_service_uuid.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                /* Door Information: Read */
                .uuid = &door_info_uuid.u,
                .access_cb = gatt_svc_access,
                .flags = BLE_GATT_CHR_F_READ,
                .val_handle = &door_info_handle,
            },
            {
                /* Authentication Challenge: Read */
                .uuid = &auth_challenge_uuid.u,
                .access_cb = gatt_svc_access,
                .flags = BLE_GATT_CHR_F_READ,
                .val_handle = &auth_challenge_handle,
            },
            {
                /* Authentication Response: Write */
                .uuid = &auth_response_uuid.u,
                .access_cb = gatt_svc_access,
                .flags = BLE_GATT_CHR_F_WRITE,
                .val_handle = &auth_response_handle,
            },
            {
                /* Command: Write */
                .uuid = &command_uuid.u,
                .access_cb = gatt_svc_access,
                .flags = BLE_GATT_CHR_F_WRITE,
                .val_handle = &command_handle,
            },
            {
                /* Response: Notify; CCCD is created automatically by NimBLE. */
                .uuid = &response_uuid.u,
                .access_cb = gatt_svc_access,
                .flags = BLE_GATT_CHR_F_NOTIFY,
                .val_handle = &response_handle,
            },
            {
                /* Door Status: Read + Notify */
                .uuid = &door_status_uuid.u,
                .access_cb = gatt_svc_access,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_NOTIFY,
                .val_handle = &door_status_handle,
            },
            { 0 }
        },
    },
    { 0 }
};

static int append_value(struct os_mbuf *om, const uint8_t *data, uint16_t len)
{
    return os_mbuf_append(om, data, len) == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

static int copy_write_value(struct os_mbuf *om, uint8_t *dst, uint16_t expected_len)
{
    uint16_t actual_len = OS_MBUF_PKTLEN(om);
    uint16_t copied = 0;
    int rc;

    if (actual_len != expected_len) {
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }

    rc = ble_hs_mbuf_to_flat(om, dst, expected_len, &copied);
    if (rc != 0 || copied != expected_len) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    return 0;
}

static int notify_value(uint16_t conn_handle, uint16_t value_handle, const uint8_t *data, uint16_t len)
{
    struct os_mbuf *om;
    int rc;

    if (conn_handle == BLE_HS_CONN_HANDLE_NONE) {
        return BLE_HS_ENOTCONN;
    }

    om = ble_hs_mbuf_from_flat(data, len);
    if (om == NULL) {
        return BLE_HS_ENOMEM;
    }

    rc = ble_gatts_notify_custom(conn_handle, value_handle, om);
    if (rc != 0) {
        os_mbuf_free_chain(om);
    }
    return rc;
}

/* Gửi một gói Response (AUTH_RESULT / ACK / RESULT) cho ĐÚNG một kết nối. */
static void send_response(uint16_t conn_handle, uint8_t message_type, uint32_t command_id,
                          uint8_t status, uint8_t error_code)
{
    uint8_t packet[RESPONSE_PACKET_LEN];

    protocol_build_response(packet, ++response_sequence, message_type,
                            command_id, status, error_code);

    if (notify_value(conn_handle, response_handle, packet, sizeof(packet)) != 0) {
        ESP_LOGW(TAG, "Khong gui duoc response notification (conn=%u)", (unsigned)conn_handle);
    }
}

static void send_result(uint16_t conn_handle, uint32_t command_id, bool success, uint8_t error_code)
{
    send_response(conn_handle, DOOR_MSG_RESULT, command_id,
                  success ? DOOR_RESULT_SUCCESS : DOOR_RESULT_FAILED,
                  success ? DOOR_ERR_NONE : error_code);
}

/* Door Status dành cho một Robot: trạng thái cửa chung, nhưng active_command_id
 * chỉ là lệnh chờ của chính Robot đó (robot_id = 0: chưa xác thực -> 0). */
static void build_status_packet(uint16_t robot_id, uint8_t packet[DOOR_STATUS_LEN])
{
    door_state_snapshot_t snapshot;

    door_state_get_snapshot(&snapshot);
    protocol_build_status(packet, DOOR_NODE_ID, (uint8_t)snapshot.state,
                          snapshot.fault_code,
                          door_state_active_command_for(robot_id));
}

/* Door Status là thông tin chung của cửa: gửi cho mọi Robot đã xác thực. */
static void notify_status_all(void)
{
    uint16_t conns[DOOR_MAX_CONNECTIONS];
    uint8_t packet[DOOR_STATUS_LEN];
    uint8_t n = auth_list_authenticated(conns);

    for (uint8_t i = 0; i < n; ++i) {
        build_status_packet(auth_get_robot_id(conns[i]), packet);
        if (notify_value(conns[i], door_status_handle, packet, sizeof(packet)) != 0) {
            ESP_LOGD(TAG, "Status notification chua gui duoc (conn=%u)", (unsigned)conns[i]);
        }
    }
}

static void send_auth_result(uint16_t conn_handle, bool accepted, uint8_t error_code)
{
    send_response(conn_handle, DOOR_MSG_AUTH_RESULT, 0U,
                  accepted ? 1U : 0U, error_code);
}

static int handle_auth_response(uint16_t conn_handle, struct os_mbuf *om)
{
    uint8_t packet[AUTH_RESPONSE_LEN];
    const uint8_t *received_hmac;
    uint16_t robot_id;
    uint32_t session_id;
    uint16_t replaced_conn = AUTH_CONN_NONE;
    door_error_t result;
    int rc;

    rc = copy_write_value(om, packet, sizeof(packet));
    if (rc != 0) {
        return rc;
    }

    if (protocol_parse_auth_response(packet, sizeof(packet), &robot_id,
                                     &session_id, &received_hmac) != DOOR_ERR_NONE) {
        return BLE_ATT_ERR_UNLIKELY;
    }

    result = auth_verify_response(conn_handle, robot_id, session_id,
                                  received_hmac, &replaced_conn);
    if (result == DOOR_ERR_INVALID) {
        /* Robot ghi Auth Response mà chưa đọc Auth Challenge. */
        return BLE_ATT_ERR_UNLIKELY;
    }

    send_auth_result(conn_handle, result == DOOR_ERR_NONE, (uint8_t)result);

    if (replaced_conn != AUTH_CONN_NONE) {
        /* Cùng robot_id vừa xác thực trên kết nối mới: ngắt kết nối cũ (thường
         * là kết nối "treo" sau khi Robot khởi động lại). */
        ESP_LOGW(TAG, "Robot 0x%04X xac thuc lai, ngat conn cu=%u",
                 robot_id, (unsigned)replaced_conn);
        ble_gap_terminate(replaced_conn, BLE_ERR_REM_USER_CONN_TERM);
    }
    return 0;
}

static int handle_command(uint16_t conn_handle, struct os_mbuf *om)
{
    uint8_t packet[COMMAND_PACKET_LEN];
    door_command_t command;
    door_ack_t ack;
    int rc;

    rc = copy_write_value(om, packet, sizeof(packet));
    if (rc != 0) {
        return rc;
    }

    if (protocol_parse_command(packet, sizeof(packet), &command) != DOOR_ERR_NONE) {
        ack = door_control_reject(conn_handle, command.command_id, DOOR_ERR_INVALID);
    } else {
        ack = door_control_submit(conn_handle, &command);
    }

    send_response(conn_handle, DOOR_MSG_ACK, command.command_id,
                  ack.ack_status, ack.error_code);

    /* Lịch sử gửi Gateway. Chỉ đẩy vào hàng đợi, không chặn callback BLE. */
    uint16_t log_robot = auth_get_robot_id(conn_handle);
    if (log_robot == 0U) {
        log_robot = command.robot_id;       /* chưa xác thực: id tự khai */
    }
    gateway_link_log(log_robot, command.command_id, (uint8_t)command.action,
                     GW_PHASE_ACK, ack.ack_status, ack.error_code);

    if (ack.done_immediately) {
        /* Lệnh xong ngay (cửa đã ở đúng vị trí, hoặc Robot chỉ nhả quyền giữ
         * cửa): báo kết quả thành công ngay sau ACK. */
        send_result(conn_handle, command.command_id, true, DOOR_ERR_NONE);
        gateway_link_log(log_robot, command.command_id, (uint8_t)command.action,
                         GW_PHASE_RESULT, DOOR_RESULT_SUCCESS, DOOR_ERR_NONE);
    } else if (ack.notify_status) {
        notify_status_all();
    }
    return 0;
}

/* door_control báo về đây khi cần gửi notify cho Robot. */
static void door_on_state_changed(void)
{
    notify_status_all();
}

static void door_on_command_done(uint16_t robot_id, uint32_t command_id,
                                 bool success, uint8_t error_code)
{
    /* Ghi TRƯỚC khi kiểm tra kết nối: Robot đã ngắt vẫn có lịch sử. */
    gateway_link_log(robot_id, command_id, 0U, GW_PHASE_RESULT,
                     success ? DOOR_RESULT_SUCCESS : DOOR_RESULT_FAILED,
                     success ? DOOR_ERR_NONE : error_code);

    /* RESULT chỉ gửi cho Robot sở hữu lệnh, tìm kết nối hiện tại của Robot đó. */
    uint16_t conn = auth_find_conn(robot_id);

    if (conn == AUTH_CONN_NONE) {
        ESP_LOGW(TAG, "Robot 0x%04X khong con ket noi, bo RESULT id=%lu",
                 robot_id, (unsigned long)command_id);
        return;
    }
    send_result(conn, command_id, success, error_code);
}

static const door_control_listener_t door_listener = {
    .on_state_changed = door_on_state_changed,
    .on_command_done = door_on_command_done,
};

static int gatt_svc_access(uint16_t conn_handle, uint16_t attr_handle, struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    uint8_t packet[DOOR_STATUS_LEN];
    (void)arg;

    switch (ctxt->op) {
    case BLE_GATT_ACCESS_OP_READ_CHR:
        if (attr_handle == door_info_handle) {
            uint8_t info[DOOR_INFO_LEN];
            protocol_build_info(info, DOOR_NODE_ID, (uint8_t)auth_get_mode(), 1U, 0U);
            /* Byte cuối (reserved) = 8 bit thấp của version Kd hiện tại, 0 = chưa có Kd.
             * Robot chỉ so sánh bằng/khác với version của Kr đang giữ để biết có cần
             * làm mới khóa không. */
            info[DOOR_INFO_LEN - 1U] = (uint8_t)(provision_store_kd_version() & 0xFFU);
            return append_value(ctxt->om, info, sizeof(info));
        }

        if (attr_handle == auth_challenge_handle) {
            uint8_t challenge[AUTH_CHALLENGE_LEN];
            uint32_t session_id;
            uint8_t nonce[DOOR_NONCE_LEN];
            if (auth_generate_challenge(conn_handle, &session_id, nonce) != 0) {
                return BLE_ATT_ERR_UNLIKELY;
            }
            protocol_build_challenge(challenge, DOOR_NODE_ID, session_id, nonce);
            return append_value(ctxt->om, challenge, sizeof(challenge));
        }

        if (attr_handle == door_status_handle) {
            build_status_packet(auth_get_robot_id(conn_handle), packet);
            return append_value(ctxt->om, packet, sizeof(packet));
        }
        return BLE_ATT_ERR_READ_NOT_PERMITTED;

    case BLE_GATT_ACCESS_OP_WRITE_CHR:
        if (attr_handle == auth_response_handle) {
            return handle_auth_response(conn_handle, ctxt->om);
        }
        if (attr_handle == command_handle) {
            return handle_command(conn_handle, ctxt->om);
        }
        return BLE_ATT_ERR_WRITE_NOT_PERMITTED;

    default:
        return BLE_ATT_ERR_UNLIKELY;
    }
}

void gatt_svr_register_cb(struct ble_gatt_register_ctxt *ctxt, void *arg)
{
    char uuid_str[BLE_UUID_STR_LEN];
    (void)arg;

    switch (ctxt->op) {
    case BLE_GATT_REGISTER_OP_SVC:
        ESP_LOGI(TAG, "Registered service %s handle=%u",
                 ble_uuid_to_str(ctxt->svc.svc_def->uuid, uuid_str),
                 ctxt->svc.handle);
        break;
    case BLE_GATT_REGISTER_OP_CHR:
        ESP_LOGI(TAG, "Registered characteristic %s value_handle=%u",
                 ble_uuid_to_str(ctxt->chr.chr_def->uuid, uuid_str),
                 ctxt->chr.val_handle);
        break;
    case BLE_GATT_REGISTER_OP_DSC:
        ESP_LOGD(TAG, "Registered descriptor %s handle=%u",
                 ble_uuid_to_str(ctxt->dsc.dsc_def->uuid, uuid_str),
                 ctxt->dsc.handle);
        break;
    default:
        break;
    }
}

const ble_uuid128_t *gatt_svr_get_service_uuid(void)
{
    return &door_service_uuid;
}

/* Chạy trong esp_timer task: ngắt các kết nối quá hạn mà chưa xác thực. Phiên
 * của chúng được xóa khi sự kiện disconnect tới (gatt_svr_on_disconnect). */
static void auth_timeout_cb(void *arg)
{
    uint16_t conns[DOOR_MAX_CONNECTIONS];
    uint8_t n;

    (void)arg;
    n = auth_list_expired(DOOR_AUTH_TIMEOUT_MS, conns);
    for (uint8_t i = 0; i < n; ++i) {
        ESP_LOGW(TAG, "conn=%u chua xac thuc sau %u ms, ngat ket noi",
                 (unsigned)conns[i], (unsigned)DOOR_AUTH_TIMEOUT_MS);
        ble_gap_terminate(conns[i], BLE_ERR_REM_USER_CONN_TERM);
    }
}

static int auth_timer_start(void)
{
    const esp_timer_create_args_t args = {
        .callback = auth_timeout_cb,
        .name = "door_auth_to",
    };

    if (auth_timer == NULL && esp_timer_create(&args, &auth_timer) != ESP_OK) {
        ESP_LOGE(TAG, "Cannot create auth timeout timer");
        return -1;
    }
    if (esp_timer_start_periodic(auth_timer, (uint64_t)DOOR_AUTH_CHECK_MS * 1000ULL) != ESP_OK) {
        ESP_LOGE(TAG, "Cannot start auth timeout timer");
        return -1;
    }
    return 0;
}

int gatt_svr_init(void)
{
    int rc;

#if CONFIG_BT_NIMBLE_GAP_SERVICE
    ble_svc_gap_init();
#endif
#if MYNEWT_VAL(BLE_GATTS)
    ble_svc_gatt_init();
#endif

    rc = ble_gatts_count_cfg(door_services);
    if (rc != 0) {
        return rc;
    }

    rc = ble_gatts_add_svcs(door_services);
    if (rc != 0) {
        return rc;
    }

    door_control_set_listener(&door_listener);

    if (auth_timer_start() != 0) {
        return -1;
    }

    ESP_LOGI(TAG, "Door Control GATT Service initialized; Door ID=0x%04X, max %u connections",
             DOOR_NODE_ID, (unsigned)DOOR_MAX_CONNECTIONS);
    return 0;
}

void gatt_svr_on_connect(uint16_t conn_handle)
{
    if (auth_on_connect(conn_handle) != 0) {
        ESP_LOGE(TAG, "Bang phien day, ngat conn=%u", (unsigned)conn_handle);
        ble_gap_terminate(conn_handle, BLE_ERR_REM_USER_CONN_TERM);
        return;
    }
    ESP_LOGI(TAG, "BLE connected; conn_handle=%u", conn_handle);
}

void gatt_svr_on_disconnect(uint16_t conn_handle)
{
    /* Lấy robot_id TRƯỚC khi xóa phiên. Nếu phiên này đã bị thu hồi vì Robot
     * xác thực lại trên kết nối mới thì robot_id = 0 và Robot vẫn giữ cửa. */
    uint16_t robot_id = auth_get_robot_id(conn_handle);

    auth_on_disconnect(conn_handle);
    if (robot_id != 0U) {
        door_control_release_robot(robot_id);
    }
    ESP_LOGI(TAG, "BLE disconnected; conn=%u, authentication session cleared", conn_handle);
}
