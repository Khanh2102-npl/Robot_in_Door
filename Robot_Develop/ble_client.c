/*
 * Robot BLE client (xem ble_client.h)
 *
 * Theo nhiệm vụ: ble_client_connect_door(door_id) đặt Door đích, lấy Kr của Door
 * đó (xin server nếu chưa có) rồi quét và kết nối.
 *
 * Chính sách khóa Kr (mỗi nhiệm vụ, tối đa HAI lần xác thực với Door):
 *   - Chưa có Kr của Door: xin server trước khi quét (Kr mới, không xin lại nữa).
 *   - Có Kr đã lưu nhưng Door trả DOOR_ERR_AUTH: ngắt kết nối, xin Kr mới, kết nối lại
 *     đúng một lần (lần 2).
 *   - Lần 2 (Kr vừa xin) mà Door vẫn trả DOOR_ERR_AUTH: DỪNG NGAY. Kr từ server đã là mới
 *     nhất, nên thử thêm vô ích: Kd trên Door khác Kd ACTIVE của server (chạy lại
 *     install-kd), hoặc Door chưa có Kd.
 *   - Door trả DOOR_ERR_PERMISSION (Robot không có trong ACL của Door): DỪNG NGAY, xin Kr
 *     mới cũng vô ích.
 *   - Server từ chối xin Kr (401/403/409...), không vào được WiFi, không có giờ: DỪNG NGAY
 *     và ghi rõ lý do.
 *   - Kr chỉ được ghi NVS sau khi Door xác nhận (kr_client_commit).
 *
 * Lỗi "tạm thời" ở giai đoạn xác thực (quá ROBOT_SESSION_TIMEOUT_MS, mất kết nối giữa
 * chừng, Door trả INVALID/INTERNAL) vẫn được kết nối lại tối đa ROBOT_AUTH_MAX_RETRIES
 * lần rồi mới báo ROBOT_EVT_AUTH_GIVEUP.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "ble_client.h"

#include <stdio.h>
#include <string.h>

#include "esp_err.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/platform_util.h"

#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"

#include "auth_client.h"
#include "gatt_client.h"
#include "kr_client.h"
#include "robot_config.h"
#include "robot_state.h"

#define TAG "ROBOT_BLE"

#define CONNECT_TIMEOUT_MS  30000

static uint8_t own_addr_type;
static bool    auto_rescan = false;
static esp_timer_handle_t session_timer;

/* Door của nhiệm vụ hiện tại. */
static volatile uint16_t target_door_id = TARGET_DOOR_ID;

/* Đếm lỗi xác thực "tạm thời" liên tiếp. Các cờ dưới đây được đặt từ NimBLE host task
 * và esp_timer task, đọc/xóa ở sự kiện disconnect. */
static uint8_t       auth_fail_count;
static volatile bool auth_failed_in_session;
static volatile bool auth_giveup_now;      /* Door đã phán quyết dứt khoát: dừng, không thử lại */

#if ROBOT_USE_SERVER_KR
static volatile bool kr_refresh_pending;   /* đã ngắt kết nối để đi xin Kr mới */
static volatile bool kr_task_running;
static volatile bool kr_fresh;             /* Kr đang dùng vừa xin trong nhiệm vụ này */
#endif

void ble_store_config_init(void);

static int  gap_event_cb(struct ble_gap_event *event, void *arg);
static void scan_start(void);

/* --------Giám sát thời gian của phiên-------- */
static void session_timer_cb(void *arg)
{
    uint16_t conn = robot_state_get_conn();
    robot_link_state_t link = robot_state_get_link();

    (void)arg;
    /* Chỉ ngắt khi vẫn chưa xác thực xong; phiên READY không bị ảnh hưởng. */
    if (conn != ROBOT_CONN_NONE && link != ROBOT_LINK_READY) {
        ESP_LOGW(TAG, "Het thoi gian thiet lap phien (link=%d), ngat ket noi", (int)link);
        if (link == ROBOT_LINK_AUTHENTICATING) {
            auth_failed_in_session = true;
        }
        ble_gap_terminate(conn, BLE_ERR_REM_USER_CONN_TERM);
    }
}

static void session_timer_arm(void)
{
    if (session_timer != NULL) {
        esp_timer_stop(session_timer);
        esp_timer_start_once(session_timer, (uint64_t)ROBOT_SESSION_TIMEOUT_MS * 1000ULL);
    }
}

static void session_timer_cancel(void)
{
    if (session_timer != NULL) {
        esp_timer_stop(session_timer);
    }
}

/* --------Xin Kr từ server (task riêng: Wi-Fi + HTTP chặn và cần stack lớn)-------- */
#if ROBOT_USE_SERVER_KR
static const char *kr_error_text(int rc)
{
    switch (rc) {
    case KR_ERR_WIFI:   return "khong vao duoc WiFi (kiem tra SSID/mat khau trong menuconfig)";
    case KR_ERR_TIME:   return "khong dong bo duoc gio (SNTP); server tu choi request lech gio";
    case KR_ERR_NET:    return "loi mang hoac server khong tra loi (kiem tra ROBOT_SERVER_URL, tuong lua)";
    case KR_ERR_UNAUTH: return "server tu choi chu ky: Ka sai, gio Robot lech, hoac Robot da bi thu hoi";
    case KR_ERR_DENIED: return "Robot chua duoc cap quyen voi Door nay tren server (PUT /api/admin/robots/.../doors/...)";
    case KR_ERR_NO_KD:  return "Door chua co Kd duoc xac nhan tren server (chay install-kd)";
    case KR_ERR_NOID:   return "Robot chua nap danh tinh (chay provision-robot roi RESET)";
    case KR_ERR_FORMAT: return "phan hoi cua server sai dinh dang hoac khong mo duoc goi Kr";
    default:            return "loi khong xac dinh";
    }
}

static void kr_task(void *arg)
{
    uint8_t key[KR_LEN];
    const uint16_t door = target_door_id;
    int rc;

    (void)arg;
    rc = kr_client_fetch(door);
    if (rc == KR_OK && kr_client_get_key(door, key) == 0) {
        auth_client_set_key(key);
        kr_fresh = true;
        ESP_LOGI(TAG, "Co Kr cua Door 0x%04X (version=%lu), bat dau quet",
                 (unsigned)door, (unsigned long)kr_client_version(door));
        if (auto_rescan) {
            scan_start();
        }
    } else {
        ESP_LOGE(TAG, "Khong xin duoc Kr cua Door 0x%04X, bo nhiem vu: %s",
                 (unsigned)door, kr_error_text(rc));
        robot_state_set_auth_giveup();
    }
    mbedtls_platform_zeroize(key, sizeof(key));
    kr_task_running = false;
    vTaskDelete(NULL);
}

static void kr_task_start(void)
{
    if (kr_task_running) {
        return;
    }
    kr_task_running = true;
    if (xTaskCreate(kr_task, "kr_task", 8192, NULL, 4, NULL) != pdPASS) {
        ESP_LOGE(TAG, "Khong tao duoc task xin Kr");
        kr_task_running = false;
        robot_state_set_auth_giveup();
    }
}
#endif

/* --------Điều phối phiên: discover -> info -> subscribe -> auth -> READY-------- */
static void session_fail(uint16_t conn, const char *reason)
{
    ESP_LOGE(TAG, "Phien that bai: %s", reason);
    ble_gap_terminate(conn, BLE_ERR_REM_USER_CONN_TERM);
}

static void on_status_read(uint16_t conn, int status, const uint8_t *data, uint16_t len, void *arg)
{
    door_status_t door_status;

    (void)arg;
    if (status == 0 && protocol_parse_status(data, len, &door_status) == DOOR_ERR_NONE) {
        robot_state_set_door_status(&door_status);
    }
    /* Không đọc được Door Status ban đầu cũng không cản trở việc gửi lệnh. */
    session_timer_cancel();
    robot_state_set_ready();
    ESP_LOGI(TAG, "San sang gui lenh (conn=%u)", (unsigned)conn);
}

static void on_auth_done(uint16_t conn, bool accepted, door_error_t error)
{
    int rc;

    if (!accepted) {
        char why[48];

        /* Robot không có trong ACL của Door: xin Kr mới cũng không thay đổi được. */
        if (error == DOOR_ERR_PERMISSION) {
            auth_giveup_now = true;
            ESP_LOGE(TAG, "Door tu choi: Robot khong co trong ACL cua Door 0x%04X "
                          "(them Robot vao ACL trong main.c cua Door)", (unsigned)target_door_id);
            session_fail(conn, "khong co quyen (PERMISSION)");
            return;
        }
#if ROBOT_USE_SERVER_KR
        if (error == DOOR_ERR_AUTH) {
            if (!kr_fresh) {
                /* Lần 1 với Kr đã lưu: có thể Kr cũ (Door xoay Kd). Xin Kr mới và thử lần 2.
                 * Không tính vào bộ đếm lỗi xác thực. */
                kr_refresh_pending = true;
                session_fail(conn, "xac thuc sai, se xin Kr moi");
                return;
            }
            /* Lần 2 với Kr vừa lấy từ server mà vẫn sai: dừng. */
            auth_giveup_now = true;
            ESP_LOGE(TAG, "Door tu choi ca Kr moi lay tu server: Kd tren Door khac Kd ACTIVE "
                          "cua server (chay lai install-kd) hoac Door chua co Kd");
            session_fail(conn, "Kr moi van sai (AUTH)");
            return;
        }
#endif
        auth_failed_in_session = true;
        snprintf(why, sizeof(why), "Door Node tu choi xac thuc, error=%u", (unsigned)error);
        session_fail(conn, why);
        return;
    }

    /* Xác thực thành công: xóa bộ đếm lỗi, lưu Kr (nếu vừa xin) vào NVS. */
    auth_fail_count = 0U;
    auth_failed_in_session = false;
#if ROBOT_USE_SERVER_KR
    kr_client_commit(target_door_id);
#endif

    rc = gatt_client_read_status(conn, on_status_read, NULL);
    if (rc != 0) {
        on_status_read(conn, rc, NULL, 0, NULL);
    }
}

static void on_subscribed(uint16_t conn, int status, void *arg)
{
    int rc;

    (void)arg;
    if (status != 0) {
        session_fail(conn, "khong bat duoc notify");
        return;
    }
    robot_state_set_link(ROBOT_LINK_AUTHENTICATING);
    rc = auth_client_start(conn, target_door_id, on_auth_done);
    if (rc != 0) {
        auth_failed_in_session = true;
        session_fail(conn, "khong bat dau duoc xac thuc");
    }
}

static void on_info_read(uint16_t conn, int status, const uint8_t *data, uint16_t len, void *arg)
{
    door_info_t info;
    int rc;

    (void)arg;
    if (status != 0 || protocol_parse_info(data, len, &info) != DOOR_ERR_NONE) {
        session_fail(conn, "doc Door Info that bai");
        return;
    }
    ESP_LOGI(TAG, "Door Info: door_id=0x%04X mode=%s fw=%u.%u", (unsigned)info.door_id,
             info.access_mode == DOOR_ACCESS_PRIVATE ? "PRIVATE" : "PUBLIC",
             (unsigned)info.fw_major, (unsigned)info.fw_minor);
    if (info.door_id != target_door_id) {
        ESP_LOGW(TAG, "Day khong phai Door Node can tim (0x%04X)", (unsigned)target_door_id);
        session_fail(conn, "sai door_id");
        return;
    }
    robot_state_set_door_info(&info);

    robot_state_set_link(ROBOT_LINK_SUBSCRIBING);
    rc = gatt_client_subscribe(conn, on_subscribed, NULL);
    if (rc != 0) {
        session_fail(conn, "khong gui duoc yeu cau subscribe");
    }
}

static void on_discovered(uint16_t conn, int status, void *arg)
{
    int rc;

    (void)arg;
    if (status != 0) {
        session_fail(conn, "discover that bai");
        return;
    }
    robot_state_set_link(ROBOT_LINK_READING_INFO);
    rc = gatt_client_read_info(conn, on_info_read, NULL);
    if (rc != 0) {
        session_fail(conn, "khong doc duoc Door Info");
    }
}

static void session_begin(uint16_t conn)
{
    int rc;

    auth_failed_in_session = false;
    robot_state_set_conn(conn);
    robot_state_set_link(ROBOT_LINK_DISCOVERING);
    session_timer_arm();
    rc = gatt_client_start(conn, on_discovered, NULL);
    if (rc != 0) {
        session_fail(conn, "gatt_client_start that bai");
    }
}

/* --------Nhận dữ liệu notify từ Door Node-------- */
static void on_door_response(uint16_t conn, const door_response_t *r)
{
    (void)conn;
    switch (r->msg_type) {
    case DOOR_MSG_AUTH_RESULT:
        auth_client_on_result(r);
        break;
    case DOOR_MSG_ACK:
        robot_state_on_ack(r);
        break;
    case DOOR_MSG_RESULT:
        robot_state_on_result(r);
        break;
    default:
        ESP_LOGW(TAG, "Door Node bao loi: command_id=%lu error=%u",
                 (unsigned long)r->command_id, (unsigned)r->error_code);
        break;
    }
}

static void on_door_status(uint16_t conn, const door_status_t *s)
{
    (void)conn;
    robot_state_set_door_status(s);
}

static const gatt_client_listener_t gatt_listener = {
    .on_response = on_door_response,
    .on_status = on_door_status,
};

/* --------Quét và kết nối-------- */
static void scan_start(void)
{
    struct ble_gap_disc_params disc_params = {0};
    int rc;

    /* Quét thụ động: UUID Door Service nằm ngay trong gói quảng bá. */
    disc_params.filter_duplicates = 1;
    disc_params.passive = 1;

    rc = ble_gap_disc(own_addr_type, BLE_HS_FOREVER, &disc_params, gap_event_cb, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "Khong bat dau quet duoc; rc=%d", rc);
        return;
    }
    robot_state_set_link(ROBOT_LINK_SCANNING);
    ESP_LOGI(TAG, "Dang quet Door Node (door_id=0x%04X)...", (unsigned)target_door_id);
}

static bool adv_has_door_service(const uint8_t *data, uint8_t len)
{
    struct ble_hs_adv_fields fields;

    if (ble_hs_adv_parse_fields(&fields, data, len) != 0) {
        return false;
    }
    for (int i = 0; i < fields.num_uuids128; ++i) {
        if (ble_uuid_cmp(&fields.uuids128[i].u, &gatt_client_service_uuid()->u) == 0) {
            return true;
        }
    }
    return false;
}

static void connect_to(const ble_addr_t *addr)
{
    int rc;

#if !(MYNEWT_VAL(BLE_HOST_ALLOW_CONNECT_WITH_SCAN))
    /* Phải dừng quét trước khi bắt đầu kết nối. */
    rc = ble_gap_disc_cancel();
    if (rc != 0) {
        ESP_LOGW(TAG, "Khong huy duoc quet; rc=%d", rc);
        return;
    }
#endif

    rc = ble_hs_id_infer_auto(0, &own_addr_type);
    if (rc != 0) {
        ESP_LOGE(TAG, "Khong xac dinh duoc kieu dia chi; rc=%d", rc);
        return;
    }

    robot_state_set_link(ROBOT_LINK_CONNECTING);
    rc = ble_gap_connect(own_addr_type, addr, CONNECT_TIMEOUT_MS, NULL, gap_event_cb, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "Ket noi that bai; rc=%d", rc);
        robot_state_set_link(ROBOT_LINK_IDLE);
        if (auto_rescan) {
            scan_start();
        }
    }
}

/* Xử lý khi mất kết nối: xin Kr mới, dừng hẳn, quét lại, hoặc bỏ cuộc vì lỗi xác thực. */
static void on_session_ended(void)
{
#if ROBOT_USE_SERVER_KR
    const bool refresh = kr_refresh_pending;
#endif
    const bool giveup_now = auth_giveup_now;
    /* Phải đọc link TRƯỚC khi robot_state_reset_session() đặt lại về IDLE. */
    const bool auth_failed = auth_failed_in_session ||
                             robot_state_get_link() == ROBOT_LINK_AUTHENTICATING;

#if ROBOT_USE_SERVER_KR
    kr_refresh_pending = false;
#endif
    auth_giveup_now = false;
    auth_failed_in_session = false;
    session_timer_cancel();
    auth_client_abort();
    robot_state_reset_session();

#if ROBOT_USE_SERVER_KR
    if (refresh) {
        if (auto_rescan) {
            ESP_LOGW(TAG, "Xin Kr moi cua Door 0x%04X roi ket noi lai (lan 2)",
                     (unsigned)target_door_id);
            kr_task_start();
        }
        return;                 /* lần xin Kr này không tính vào lỗi xác thực */
    }
#endif

    if (giveup_now) {
        auth_fail_count = 0U;
        auto_rescan = false;
        robot_state_set_auth_giveup();
        return;
    }

    if (auth_failed) {
        auth_fail_count++;
        if (auth_fail_count > ROBOT_AUTH_MAX_RETRIES) {
            ESP_LOGE(TAG, "Xac thuc loi %u lan (da thu lai %u lan), DUNG ket noi lai",
                     (unsigned)auth_fail_count, (unsigned)ROBOT_AUTH_MAX_RETRIES);
            auth_fail_count = 0U;
            robot_state_set_auth_giveup();
            return;
        }
        ESP_LOGW(TAG, "Loi xac thuc, ket noi lai lan %u/%u",
                 (unsigned)auth_fail_count, (unsigned)ROBOT_AUTH_MAX_RETRIES);
    }

    if (auto_rescan) {
        scan_start();
    }
}

/* --------Sự kiện GAP-------- */
static int gap_event_cb(struct ble_gap_event *event, void *arg)
{
    (void)arg;

    switch (event->type) {
    case BLE_GAP_EVENT_DISC:
        /* Chỉ quan tâm thiết bị quảng bá có thể kết nối. */
        if (event->disc.event_type != BLE_HCI_ADV_RPT_EVTYPE_ADV_IND &&
            event->disc.event_type != BLE_HCI_ADV_RPT_EVTYPE_DIR_IND) {
            return 0;
        }
        if (adv_has_door_service(event->disc.data, event->disc.length_data)) {
            ESP_LOGI(TAG, "Thay Door Service, dang ket noi...");
            connect_to(&event->disc.addr);
        }
        return 0;

#if CONFIG_EXAMPLE_EXTENDED_ADV
    case BLE_GAP_EVENT_EXT_DISC:
        if (event->ext_disc.legacy_event_type != BLE_HCI_ADV_RPT_EVTYPE_ADV_IND &&
            event->ext_disc.legacy_event_type != BLE_HCI_ADV_RPT_EVTYPE_DIR_IND) {
            return 0;
        }
        if (adv_has_door_service(event->ext_disc.data, event->ext_disc.length_data)) {
            ESP_LOGI(TAG, "Thay Door Service, dang ket noi...");
            connect_to(&event->ext_disc.addr);
        }
        return 0;
#endif

    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            ESP_LOGI(TAG, "Da ket noi Door Node; conn_handle=%u",
                     (unsigned)event->connect.conn_handle);
            session_begin(event->connect.conn_handle);
        } else {
            ESP_LOGW(TAG, "Ket noi that bai; status=%d", event->connect.status);
            robot_state_set_link(ROBOT_LINK_IDLE);
            if (auto_rescan) {
                scan_start();
            }
        }
        return 0;

    case BLE_GAP_EVENT_DISCONNECT:
        ESP_LOGW(TAG, "Mat ket noi; reason=%d", event->disconnect.reason);
        gatt_client_on_disconnect(event->disconnect.conn.conn_handle);
        on_session_ended();
        return 0;

    case BLE_GAP_EVENT_DISC_COMPLETE:
        ESP_LOGI(TAG, "Quet ket thuc; reason=%d", event->disc_complete.reason);
        return 0;

    case BLE_GAP_EVENT_NOTIFY_RX:
        gatt_client_on_notify(event->notify_rx.conn_handle, event->notify_rx.attr_handle,
                              event->notify_rx.om);
        return 0;

    case BLE_GAP_EVENT_MTU:
        ESP_LOGI(TAG, "MTU updated: conn=%u mtu=%u", (unsigned)event->mtu.conn_handle,
                 (unsigned)event->mtu.value);
        return 0;

    case BLE_GAP_EVENT_ENC_CHANGE:
        ESP_LOGI(TAG, "Link encryption changed; status=%d", event->enc_change.status);
        return 0;

    default:
        return 0;
    }
}

/* --------Callback của NimBLE host-------- */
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
    /* Không tự quét: chỉ quét khi có nhiệm vụ (ble_client_connect_door). */
    ESP_LOGI(TAG, "BLE san sang, cho nhiem vu");
}

static void host_task(void *param)
{
    (void)param;
    ESP_LOGI(TAG, "NimBLE host task started");
    nimble_port_run();
    nimble_port_freertos_deinit();
}

/* --------API-------- */
int ble_client_init(const char *device_name)
{
    esp_err_t err;
    int rc;
    const esp_timer_create_args_t timer_args = {
        .callback = session_timer_cb,
        .name = "robot_session",
    };

    err = nimble_port_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "NimBLE initialization failed: %s", esp_err_to_name(err));
        return (int)err;
    }

    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;

    /* Cùng cấu hình bảo mật với Door Node. Các characteristic của Door Node
     * không yêu cầu mã hóa liên kết nên Robot không chủ động ghép đôi; việc
     * xác thực Robot do HMAC ở tầng ứng dụng (auth_client) đảm nhiệm. */
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_NO_IO;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 0;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_our_key_dist |= BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist |= BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;

    rc = gatt_client_init();
    if (rc != 0) {
        return rc;
    }
    gatt_client_set_listener(&gatt_listener);

#if CONFIG_BT_NIMBLE_GAP_SERVICE
    rc = ble_svc_gap_device_name_set(device_name);
    if (rc != 0) {
        ESP_LOGE(TAG, "Cannot set BLE device name; rc=%d", rc);
        return rc;
    }
#else
    (void)device_name;
#endif

    if (esp_timer_create(&timer_args, &session_timer) != ESP_OK) {
        ESP_LOGE(TAG, "Cannot create session timer");
        return -1;
    }

    auth_fail_count = 0U;
    auth_failed_in_session = false;
    auth_giveup_now = false;

    ble_store_config_init();
    return 0;
}

void ble_client_start(void)
{
    nimble_port_freertos_init(host_task);
}

int ble_client_connect_door(uint16_t door_id)
{
#if ROBOT_USE_SERVER_KR
    uint8_t key[KR_LEN];
#endif

    if (door_id == 0U) {
        return BLE_HS_EINVAL;
    }
    if (!ble_hs_synced()) {
        return BLE_HS_ENOTSYNCED;
    }
#if ROBOT_USE_SERVER_KR
    if (kr_task_running) {
        return BLE_HS_EBUSY;
    }
#endif
    if (robot_state_get_link() != ROBOT_LINK_IDLE) {
        return BLE_HS_EBUSY;
    }

    target_door_id = door_id;
    auth_fail_count = 0U;
    auth_failed_in_session = false;
    auth_giveup_now = false;
    auto_rescan = true;
    robot_state_clear_giveup();

#if ROBOT_USE_SERVER_KR
    kr_refresh_pending = false;
    kr_fresh = false;
    if (kr_client_get_key(door_id, key) == 0) {
        auth_client_set_key(key);               /* có Kr lưu từ trước: dùng ngay */
        mbedtls_platform_zeroize(key, sizeof(key));
        ESP_LOGI(TAG, "Dung Kr da luu cua Door 0x%04X (version=%lu)", (unsigned)door_id,
                 (unsigned long)kr_client_version(door_id));
        scan_start();
    } else {
        mbedtls_platform_zeroize(key, sizeof(key));
        ESP_LOGI(TAG, "Chua co Kr cua Door 0x%04X, xin tu server", (unsigned)door_id);
        kr_fresh = true;                        /* Kr sắp xin là mới: sai thì không xin lại */
        kr_task_start();
    }
#else
    scan_start();
#endif
    return 0;
}

void ble_client_cancel(void)
{
    uint16_t conn;

    auto_rescan = false;
#if ROBOT_USE_SERVER_KR
    kr_refresh_pending = false;
#endif
    (void)ble_gap_disc_cancel();        /* lỗi nếu không đang quét: bỏ qua */
    (void)ble_gap_conn_cancel();        /* lỗi nếu không đang kết nối: bỏ qua */
    conn = robot_state_get_conn();
    if (conn != ROBOT_CONN_NONE) {
        ble_gap_terminate(conn, BLE_ERR_REM_USER_CONN_TERM);
    } else {
        robot_state_set_link(ROBOT_LINK_IDLE);
    }
}

void ble_client_set_auto_rescan(bool enable)
{
    auto_rescan = enable;
}

int ble_client_disconnect(void)
{
    uint16_t conn = robot_state_get_conn();

    if (conn == ROBOT_CONN_NONE) {
        return BLE_HS_ENOTCONN;
    }
    return ble_gap_terminate(conn, BLE_ERR_REM_USER_CONN_TERM);
}

static void on_command_written(uint16_t conn, int status, void *arg)
{
    (void)conn;
    (void)arg;
    if (status != 0) {
        /* Door Node từ chối ghi (độ dài sai...). Không có ACK nào theo sau;
         * task ứng dụng sẽ hết thời gian chờ và gửi lại. */
        ESP_LOGW(TAG, "Ghi Command bi tu choi; status=%d", status);
    }
}

int ble_client_send_command(const door_command_t *command)
{
    uint8_t packet[COMMAND_PACKET_LEN];
    uint16_t conn = robot_state_get_conn();

    if (command == NULL) {
        return BLE_HS_EINVAL;
    }
    if (conn == ROBOT_CONN_NONE || robot_state_get_link() != ROBOT_LINK_READY) {
        return BLE_HS_ENOTCONN;
    }
    protocol_build_command(packet, command->sequence, command->robot_id, command->door_id,
                           command->command_id, command->action);
    ESP_LOGI(TAG, "Gui COMMAND id=%lu action=%u", (unsigned long)command->command_id,
             (unsigned)command->action);
    return gatt_client_write_command(conn, packet, sizeof(packet), on_command_written, NULL);
}