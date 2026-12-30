/*
 * Tệp chính khởi chạy ứng dụng Robot.
 * ESP-IDF / NimBLE
 *
 * Robot KHÔNG tự chạy khi bật nguồn. Mọi thao tác bắt đầu từ nút nhấn
 * (robot_button.h):
 *   - OPEN : (xin Kr nếu chưa có) -> quét -> kết nối -> xác thực -> OPEN.
 *            Thành công thì GIỮ kết nối, để Door Node vẫn coi Robot đang giữ cửa.
 *   - CLOSE: dùng lại kết nối (chưa có thì kết nối như trên) -> CLOSE -> ngắt.
 * Nhấn nút trong lúc Robot đang xử lý lệnh trước sẽ bị bỏ qua.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include "host/ble_hs.h"            /* BLE_HS_ENOTSYNCED, BLE_HS_* */

#include "auth_client.h"
#include "ble_client.h"
#include "kr_client.h"
#include "protocol.h"
#include "robot_button.h"
#include "robot_config.h"
#include "robot_provision_console.h"
#include "robot_state.h"
#include "robot_store.h"

#define TAG                 "ROBOT"
#define ROBOT_TASK_STACK    4096
#define ROBOT_TASK_PRIORITY 5

/* Mã lỗi DOOR_ERR_CANCELLED của Door Node (protocol.h phía Door). */
#define ROBOT_ERR_CANCELLED 0x09U

/* robot_id của Robot này: đọc từ NVS lúc khởi động (hoặc ROBOT_ID ở chế độ khóa mẫu). */
static uint16_t g_robot_id;

#if !ROBOT_USE_SERVER_KR
/* Khóa mẫu, chỉ dùng khi ROBOT_USE_SERVER_KR = 0 (Door ở chế độ thử nghiệm, chưa có Kd). */
static const uint8_t door_key[DOOR_KEY_LEN] = ROBOT_DOOR_KEY_INIT;
#endif

static const char *door_error_text(uint8_t error)
{
    switch (error) {
    case DOOR_ERR_BUSY:        return "cua dang FAULT hoac Robot khac dang giu cua mo";
    case DOOR_ERR_QUEUE_FULL:  return "hang doi lenh cua da day";
    case DOOR_ERR_PERMISSION:  return "Robot khong co quyen voi lenh nay";
    case DOOR_ERR_AUTH:        return "chua xac thuc";
    case ROBOT_ERR_CANCELLED:  return "lenh bi huy (OPEN duoc uu tien hon CLOSE)";
    default:                   return "";
    }
}

/* Gửi một lệnh tới Door door_id và chờ kết quả cuối. Trả true nếu Door Node báo
 * SUCCESS. Chạy trong task ứng dụng nên được phép chặn. */
static bool run_command(uint16_t door_id, door_action_t action)
{
    door_command_t command = {
        .robot_id   = g_robot_id,
        .door_id    = door_id,
        .sequence   = robot_state_next_sequence(),
        .command_id = robot_state_next_command_id(),
        .action     = action,
    };
    robot_snapshot_t snap;
    EventBits_t bits = 0;
    bool acked = false;

    robot_state_begin_command(command.command_id, action);

    /* Chờ ACK; không có thì gửi lại CÙNG command_id (Door Node không thực thi lặp). */
    for (unsigned attempt = 0; attempt <= ROBOT_ACK_RETRIES && !acked; ++attempt) {
        int rc = ble_client_send_command(&command);

        if (rc != 0) {
            ESP_LOGW(TAG, "Gui lenh that bai (lan %u); rc=%d", attempt + 1U, rc);
        }
        bits = robot_state_wait(ROBOT_EVT_CMD_ACK | ROBOT_EVT_DISCONNECTED,
                                pdMS_TO_TICKS(ROBOT_ACK_TIMEOUT_MS));
        if (bits & ROBOT_EVT_DISCONNECTED) {
            ESP_LOGW(TAG, "Mat ket noi khi cho ACK");
            return false;
        }
        acked = (bits & ROBOT_EVT_CMD_ACK) != 0U;
    }
    if (!acked) {
        ESP_LOGE(TAG, "Khong nhan duoc ACK cho lenh id=%lu", (unsigned long)command.command_id);
        return false;
    }

    robot_state_get_snapshot(&snap);
    if (!snap.ack_accepted) {
        ESP_LOGE(TAG, "Door Node tu choi lenh id=%lu, error=%u (%s)",
                 (unsigned long)command.command_id, (unsigned)snap.ack_error,
                 door_error_text(snap.ack_error));
        return false;
    }

    bits = robot_state_wait(ROBOT_EVT_CMD_RESULT | ROBOT_EVT_DISCONNECTED,
                            pdMS_TO_TICKS(ROBOT_RESULT_TIMEOUT_MS));
    if (!(bits & ROBOT_EVT_CMD_RESULT)) {
        ESP_LOGE(TAG, "Khong co ket qua cua lenh id=%lu (mat ket noi hoac het gio)",
                 (unsigned long)command.command_id);
        return false;
    }

    robot_state_get_snapshot(&snap);
    if (!snap.result_success) {
        ESP_LOGE(TAG, "Lenh id=%lu THAT BAI, error=%u (%s)",
                 (unsigned long)command.command_id, (unsigned)snap.result_error,
                 door_error_text(snap.result_error));
        return false;
    }
    ESP_LOGI(TAG, "Lenh id=%lu THANH CONG", (unsigned long)command.command_id);
    return true;
}

/* Sau CLOSE thành công, kiểm tra cửa có thật sự đóng không. Với Door Node nhiều
 * Robot, SUCCESS có thể chỉ là "đã nhả quyền giữ cửa" khi Robot khác còn giữ. */
static void log_door_after_close(void)
{
    robot_snapshot_t snap;

    robot_state_get_snapshot(&snap);
    if (!snap.door_status_valid) {
        return;
    }
    if (snap.door_status.state == DOOR_STATE_OPEN) {
        ESP_LOGW(TAG, "CLOSE xong nhung cua VAN MO: Robot khac dang giu cua, "
                      "Door Node chi nha quyen giu cua cua Robot nay");
    } else if (snap.door_status.state == DOOR_STATE_CLOSED) {
        ESP_LOGI(TAG, "Cua da dong");
    }
}

/* Ngắt kết nối / hủy việc đang dở, chờ tới khi BLE client rảnh. */
static void end_session(void)
{
    ble_client_cancel();
    for (int i = 0; i < 50 && robot_state_get_link() != ROBOT_LINK_IDLE; ++i) {
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

/* Đảm bảo đã kết nối và xác thực với door_id. */
static bool ensure_session(uint16_t door_id)
{
    EventBits_t bits;
    int rc = BLE_HS_ENOTSYNCED;

    if (robot_state_get_link() == ROBOT_LINK_READY) {
        return true;                    /* còn kết nối từ lần OPEN trước */
    }

    /* BLE host có thể chưa đồng bộ ngay sau khi khởi động: thử lại vài lần. */
    for (int i = 0; i < 10 && rc == BLE_HS_ENOTSYNCED; ++i) {
        rc = ble_client_connect_door(door_id);
        if (rc == BLE_HS_ENOTSYNCED) {
            vTaskDelay(pdMS_TO_TICKS(500));
        }
    }
    if (rc != 0) {
        ESP_LOGE(TAG, "Khong bat dau duoc ket noi Door 0x%04X; rc=%d", (unsigned)door_id, rc);
        return false;
    }

    bits = robot_state_wait(ROBOT_EVT_READY | ROBOT_EVT_AUTH_GIVEUP,
                            pdMS_TO_TICKS(ROBOT_MISSION_CONNECT_TIMEOUT_MS));
    if (bits & ROBOT_EVT_READY) {
        /* Nếu sau này mất kết nối thì không tự quét lại: chờ người dùng nhấn nút. */
        ble_client_set_auto_rescan(false);
        ESP_LOGI(TAG, "Da xac thuc voi Door Node 0x%04X", (unsigned)door_id);
        return true;
    }

    ESP_LOGE(TAG, "Khong ket noi/xac thuc duoc voi Door 0x%04X (%s)", (unsigned)door_id,
             (bits & ROBOT_EVT_AUTH_GIVEUP) ? "xem loi ROBOT_KR / ROBOT_BLE phia tren"
                                            : "het thoi gian");
    end_session();
    return false;
}

static void handle_button(uint16_t door_id, door_action_t action)
{
    bool ok;

    if (!ensure_session(door_id)) {
        return;
    }
    ok = run_command(door_id, action);

    if (action == DOOR_ACTION_OPEN && ok) {
        ESP_LOGI(TAG, "Giu ket noi, nhan CLOSE de dong cua");
        return;
    }
    if (action == DOOR_ACTION_CLOSE && ok) {
        log_door_after_close();
    }
    end_session();
}

/* Task ứng dụng: chỉ làm việc khi có nút nhấn. */
static void robot_task(void *arg)
{
    (void)arg;

    ESP_LOGI(TAG, "Cho nhan nut (Door 0x%04X)", (unsigned)TARGET_DOOR_ID);
    for (;;) {
        door_action_t action = robot_button_wait(portMAX_DELAY);

        if (action == DOOR_ACTION_NONE) {
            continue;
        }
        handle_button(TARGET_DOOR_ID, action);
        robot_button_flush();           /* bỏ lần nhấn trong lúc đang bận */
        ESP_LOGI(TAG, "San sang nhan lenh tiep theo");
    }
}

void app_main(void)
{
    esp_err_t err;
    int rc;

    /* Khởi tạo NVS: NimBLE lưu bonding, robot_state lưu bộ đếm command_id,
     * kr_client lưu Kr của từng Door, robot_store lưu danh tính Robot. */
    err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);

    rc = robot_state_init();
    if (rc != 0) {
        ESP_LOGE(TAG, "Robot state initialization failed; rc=%d", rc);
        return;
    }

    rc = robot_store_init();
    if (rc != 0) {
        ESP_LOGE(TAG, "Robot store initialization failed; rc=%d", rc);
        return;
    }

    /* Console provisioning luôn chạy để Station nạp danh tính, kể cả khi chưa có danh tính. */
    rc = robot_provision_console_start();
    if (rc != 0) {
        ESP_LOGE(TAG, "Provision console start failed; rc=%d", rc);
        return;
    }

#if ROBOT_USE_SERVER_KR
    if (robot_store_get_identity(&g_robot_id, NULL, NULL) != RSTORE_OK) {
        ESP_LOGW(TAG, "Robot CHUA nap danh tinh: chay 'provision_station.py provision-robot' "
                      "roi RESET board. Console provisioning van dang chay.");
        return;
    }
    auth_client_init(g_robot_id, NULL);         /* khóa Kr của từng Door do kr_client cấp */
#else
    g_robot_id = ROBOT_ID;
    auth_client_init(g_robot_id, door_key);
#endif

    rc = kr_client_init();
    if (rc != 0) {
        ESP_LOGE(TAG, "Kr client initialization failed; rc=%d", rc);
        return;
    }

    rc = ble_client_init(ROBOT_DEVICE_NAME);
    if (rc != 0) {
        ESP_LOGE(TAG, "BLE client initialization failed; rc=%d", rc);
        return;
    }

    rc = robot_button_init();
    if (rc != 0) {
        ESP_LOGE(TAG, "Button initialization failed; rc=%d", rc);
        return;
    }

    if (xTaskCreate(robot_task, "robot_task", ROBOT_TASK_STACK, NULL,
                    ROBOT_TASK_PRIORITY, NULL) != pdPASS) {
        ESP_LOGE(TAG, "Cannot create robot task");
        return;
    }

    ble_client_start();

    ESP_LOGI(TAG, "Robot ready: Robot ID=0x%04X", (unsigned)g_robot_id);
}