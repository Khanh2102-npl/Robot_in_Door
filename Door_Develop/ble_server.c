/*
 * Door Node BLE server (xem ble_server.h)
 *
 * Hỗ trợ nhiều kết nối đồng thời (tối đa DOOR_MAX_CONNECTIONS): quảng bá được
 * bật lại sau mỗi kết nối và chỉ tạm dừng khi đã đủ số kết nối.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "ble_server.h"

#include <string.h>

#include "esp_err.h"
#include "esp_log.h"

#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/ble_gap.h"
#include "host/ble_store.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

#include "door_config.h"
#include "gatt_server.h"

#define TAG "DOOR_BLE"

_Static_assert(DOOR_MAX_CONNECTIONS <= MYNEWT_VAL(BLE_MAX_CONNECTIONS),
               "DOOR_MAX_CONNECTIONS vuot CONFIG_BT_NIMBLE_MAX_CONNECTIONS: "
               "dat CONFIG_BT_NIMBLE_MAX_CONNECTIONS >= DOOR_MAX_CONNECTIONS");

static uint8_t own_addr_type;
static char device_name_buf[BLE_SERVER_NAME_MAX_LEN + 1U];
static uint8_t connection_count;

/* Hàm này được cung cấp bởi thành phần cấu hình lưu trữ NimBLE trong ví dụ. */
void ble_store_config_init(void);

static int gap_event_cb(struct ble_gap_event *event, void *arg);

/* -------------------------------------------------------------------------- */
/* Quảng bá BLE                                                               */
/* -------------------------------------------------------------------------- */
static void advertise(void)
{
    struct ble_gap_adv_params adv_params;
    struct ble_hs_adv_fields adv_fields;
    struct ble_hs_adv_fields rsp_fields;
    const char *device_name;
    int rc;

    /* Đang quảng bá rồi thì thôi (ble_gap_adv_set_fields trả BUSY nếu gọi lúc này). */
    if (ble_gap_adv_active()) {
        return;
    }
    /* Hết chỗ kết nối: không quảng bá nữa, sẽ tiếp tục khi có Robot ngắt. */
    if (connection_count >= DOOR_MAX_CONNECTIONS) {
        ESP_LOGI(TAG, "Dat toi da %u ket noi, tam dung quang ba",
                 (unsigned)DOOR_MAX_CONNECTIONS);
        return;
    }

    /* Gói quảng bá gồm Flags và UUID 128-bit của dịch vụ Door Node.
     * Robot quét tìm UUID này, kết nối đến Door Node, sau đó đọc Door
     * Information để so sánh Door ID của nút vừa tìm thấy với Door ID đích. */
    memset(&adv_fields, 0, sizeof(adv_fields));
    adv_fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    adv_fields.uuids128 = (ble_uuid128_t *)gatt_svr_get_service_uuid();
    adv_fields.num_uuids128 = 1;
    adv_fields.uuids128_is_complete = 1;

    rc = ble_gap_adv_set_fields(&adv_fields);
    if (rc != 0) {
        ESP_LOGE(TAG, "Cannot set advertising data; rc=%d", rc);
        return;
    }

    /* Đưa tên thiết bị đầy đủ vào gói phản hồi quét để tiết kiệm dung lượng gói quảng bá. */
    memset(&rsp_fields, 0, sizeof(rsp_fields));
#if CONFIG_BT_NIMBLE_GAP_SERVICE
    device_name = ble_svc_gap_device_name();
#else
    device_name = device_name_buf;
#endif
    rsp_fields.name = (uint8_t *)device_name;
    rsp_fields.name_len = strlen(device_name);
    rsp_fields.name_is_complete = 1;

    rc = ble_gap_adv_rsp_set_fields(&rsp_fields);
    if (rc != 0) {
        ESP_LOGE(TAG, "Cannot set scan response data; rc=%d", rc);
        return;
    }

    memset(&adv_params, 0, sizeof(adv_params));
    adv_params.conn_mode = BLE_GAP_CONN_MODE_UND;
    adv_params.disc_mode = BLE_GAP_DISC_MODE_GEN;

    rc = ble_gap_adv_start(own_addr_type, NULL, BLE_HS_FOREVER,
                           &adv_params, gap_event_cb, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "Cannot start advertising; rc=%d", rc);
        return;
    }

    ESP_LOGI(TAG, "Advertising as %s; Door ID=0x%04X (%u/%u connections)",
             device_name, (unsigned int)DOOR_NODE_ID,
             (unsigned int)connection_count, (unsigned int)DOOR_MAX_CONNECTIONS);
}

/* -------------------------------------------------------------------------- */
/* Các sự kiện GAP                                                            */
/* -------------------------------------------------------------------------- */
static int gap_event_cb(struct ble_gap_event *event, void *arg)
{
    int rc;
    struct ble_gap_conn_desc desc;

    (void)arg;

    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            connection_count++;
            ESP_LOGI(TAG, "Robot connected; conn_handle=%u (%u/%u)",
                     (unsigned int)event->connect.conn_handle,
                     (unsigned int)connection_count, (unsigned int)DOOR_MAX_CONNECTIONS);

            gatt_svr_on_connect(event->connect.conn_handle);

            rc = ble_gap_conn_find(event->connect.conn_handle, &desc);
            if (rc == 0) {
                ESP_LOGI(TAG,
                         "Peer addr type=%u, encrypted=%u, authenticated=%u, bonded=%u",
                         (unsigned int)desc.peer_ota_addr.type,
                         (unsigned int)desc.sec_state.encrypted,
                         (unsigned int)desc.sec_state.authenticated,
                         (unsigned int)desc.sec_state.bonded);
            }
            /* NimBLE tự dừng quảng bá khi có kết nối: bật lại để Robot khác
             * vẫn thấy Door Node (advertise() tự bỏ qua nếu đã đủ kết nối). */
            advertise();
        } else {
            ESP_LOGW(TAG, "Connection failed; status=%d", event->connect.status);
            advertise();
        }
        return 0;

    case BLE_GAP_EVENT_DISCONNECT:
        ESP_LOGW(TAG, "Robot disconnected; conn_handle=%u reason=%d",
                 (unsigned int)event->disconnect.conn.conn_handle,
                 event->disconnect.reason);
        if (connection_count > 0U) {
            connection_count--;
        }
        /* Chỉ xóa phiên của kết nối này. Cửa đang chuyển động vẫn tiếp tục
         * bình thường, không phụ thuộc kết nối BLE. */
        gatt_svr_on_disconnect(event->disconnect.conn.conn_handle);
        advertise();
        return 0;

    case BLE_GAP_EVENT_ADV_COMPLETE:
        ESP_LOGI(TAG, "Advertising completed; reason=%d",
                 event->adv_complete.reason);
        advertise();
        return 0;

    case BLE_GAP_EVENT_SUBSCRIBE:
        ESP_LOGI(TAG,
                 "Subscription: conn=%u attr=%u notify=%u indicate=%u",
                 (unsigned int)event->subscribe.conn_handle,
                 (unsigned int)event->subscribe.attr_handle,
                 (unsigned int)event->subscribe.cur_notify,
                 (unsigned int)event->subscribe.cur_indicate);
        return 0;

    case BLE_GAP_EVENT_MTU:
        ESP_LOGI(TAG, "MTU updated: conn=%u mtu=%u",
                 (unsigned int)event->mtu.conn_handle,
                 (unsigned int)event->mtu.value);
        return 0;

    case BLE_GAP_EVENT_ENC_CHANGE:
        ESP_LOGI(TAG, "Link encryption changed; status=%d",
                 event->enc_change.status);
        return 0;

    default:
        return 0;
    }
}

/* -------------------------------------------------------------------------- */
/* Các hàm callback của NimBLE Host                                           */
/* -------------------------------------------------------------------------- */
static void on_reset(int reason)
{
    ESP_LOGE(TAG, "NimBLE host reset; reason=%d", reason);
}

static void on_sync(void)
{
    int rc;

    rc = ble_hs_util_ensure_addr(0);
    if (rc != 0) {
        ESP_LOGE(TAG, "Cannot ensure BLE identity address; rc=%d", rc);
        return;
    }

    rc = ble_hs_id_infer_auto(0, &own_addr_type);
    if (rc != 0) {
        ESP_LOGE(TAG, "Cannot infer BLE address type; rc=%d", rc);
        return;
    }

    advertise();
}

static void host_task(void *param)
{
    (void)param;
    ESP_LOGI(TAG, "NimBLE host task started");
    nimble_port_run();
    nimble_port_freertos_deinit();
}

/* -------------------------------------------------------------------------- */
/* API                                                                        */
/* -------------------------------------------------------------------------- */
int ble_server_init(const char *device_name)
{
    esp_err_t err;
    int rc;

    if (device_name == NULL || strlen(device_name) > BLE_SERVER_NAME_MAX_LEN) {
        ESP_LOGE(TAG, "Invalid BLE device name");
        return -1;
    }
    memcpy(device_name_buf, device_name, strlen(device_name) + 1U);

    /* Khởi tạo cổng giao tiếp với bộ điều khiển và Host của NimBLE. */
    err = nimble_port_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "NimBLE initialization failed: %s", esp_err_to_name(err));
        return (int)err;
    }

    /* Cấu hình các hàm callback của NimBLE Host và hàm đăng ký GATT. */
    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.gatts_register_cb = gatt_svr_register_cb;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;

    /*
     * BLE Secure Connections kết hợp bonding giúp bảo vệ liên kết BLE
     * trên các thiết bị có hỗ trợ.
     * NO_IO nghĩa là phương thức ghép đôi này tự nó không cung cấp khả năng
     * chống tấn công giả mạo ở giữa (MITM). Vì vậy, cơ chế xác thực
     * challenge-response bằng HMAC ở tầng ứng dụng trong auth_server.c vẫn
     * cần thiết để xác thực Robot.
     */
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_NO_IO;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 0;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_our_key_dist |= BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist |= BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;

    /* Khởi tạo dịch vụ GATT tùy chỉnh của Door Node. */
    rc = gatt_svr_init();
    if (rc != 0) {
        ESP_LOGE(TAG, "Door GATT server initialization failed; rc=%d", rc);
        return rc;
    }

#if CONFIG_BT_NIMBLE_GAP_SERVICE
    rc = ble_svc_gap_device_name_set(device_name_buf);
    if (rc != 0) {
        ESP_LOGE(TAG, "Cannot set BLE device name; rc=%d", rc);
        return rc;
    }
#endif

    /* Khởi tạo vùng lưu trữ thông tin bonding BLE lâu dài. */
    ble_store_config_init();

    return 0;
}

void ble_server_start(void)
{
    nimble_port_freertos_init(host_task);
}
