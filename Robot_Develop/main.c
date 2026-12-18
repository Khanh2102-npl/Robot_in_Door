/*
 * Tệp chính khởi chạy ứng dụng Robot.
 * ESP-IDF / NimBLE
 *
 * Vai trò trong phiên bản nguyên mẫu hiện tại:
 *   - Robot là BLE Central / GATT Client; Door Node là BLE Peripheral / GATT Server.
 *   - Robot kết nối trực tiếp với Door Node (chưa dùng API Server hoặc MQTT).
 *   - Door Node nhận nhiều Robot cùng lúc. Mỗi Robot có ROBOT_ID và khóa riêng,
 *     command_id chỉ duy nhất trong phạm vi một Robot.
 *   - Các mô-đun: protocol.c (định dạng gói tin, dùng chung với Door Node),
 *     ble_client.c (scan, kết nối, điều phối phiên), gatt_client.c (khám phá và
 *     truy cập GATT), auth_client.c (xác thực HMAC), robot_state.c (trạng thái
 *     Robot). Tệp này chỉ khởi tạo các mô-đun theo thứ tự và chạy kịch bản thử
 *     nghiệm (robot_task).
 *
 * Quy tắc "giữ cửa" của Door Node (xem door_state.h bên Door):
 *   - OPEN được chấp nhận thì Robot này trở thành người giữ cửa mở.
 *   - CLOSE khi còn Robot khác giữ cửa: Door Node chỉ nhả quyền giữ của Robot này
 *     và báo SUCCESS, cửa VẪN MỞ. Robot phải đọc Door Status để biết cửa còn mở.
 *   - CLOSE từ Robot không giữ cửa trong khi Robot khác giữ: bị từ chối BUSY.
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

#include "auth_client.h"
#include "ble_client.h"
#include "protocol.h"
#include "robot_config.h"
#include "robot_state.h"
#include "robot_store.h"
#include "robot_provision_console.h"

#define TAG                 "ROBOT"
#define ROBOT_TASK_STACK    4096
#define ROBOT_TASK_PRIORITY 5

/* Mã lỗi DOOR_ERR_CANCELLED của Door Node (protocol.h phía Door). protocol.h của
 * Robot chưa có enum này nên khai báo cục bộ; có thể bỏ khi đồng bộ protocol.h. */
#define ROBOT_ERR_CANCELLED 0x09U

static const uint8_t door_key[DOOR_KEY_LEN] = ROBOT_DOOR_KEY_INIT;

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

/* Gửi một lệnh và chờ kết quả cuối. Trả true nếu Door Node báo SUCCESS.
 * Chạy trong task ứng dụng nên được phép chặn. */
static bool run_command(door_action_t action)
{
    door_command_t command = {
        .robot_id   = ROBOT_ID,
        .door_id    = TARGET_DOOR_ID,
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

/* Task ứng dụng: chờ phiên sẵn sàng rồi thực hiện kịch bản thử nghiệm. */
static void robot_task(void *arg)
{
    (void)arg;

    for (;;) {
        EventBits_t bits = robot_state_wait(ROBOT_EVT_READY | ROBOT_EVT_AUTH_GIVEUP,
                                            portMAX_DELAY);

        if (bits & ROBOT_EVT_AUTH_GIVEUP) {
            /* Xác thực lỗi quá ROBOT_AUTH_MAX_RETRIES lần: ble_client đã ngừng quét
             * và kết nối lại. Kiểm tra ROBOT_ID/khóa có trong ACL của Door Node,
             * rồi reset Robot. */
            ESP_LOGE(TAG, "Xac thuc Door Node 0x%04X that bai nhieu lan, Robot dung ket noi. "
                          "Kiem tra ROBOT_ID/khoa trong ACL cua Door Node roi khoi dong lai.",
                     (unsigned)TARGET_DOOR_ID);
            vTaskDelay(portMAX_DELAY);
            continue;
        }

        ESP_LOGI(TAG, "Da xac thuc voi Door Node 0x%04X", (unsigned)TARGET_DOOR_ID);

#if ROBOT_DEMO_AUTO_COMMAND
        if (run_command(DOOR_ACTION_OPEN)) {
            vTaskDelay(pdMS_TO_TICKS(ROBOT_DEMO_HOLD_MS));
            if (run_command(DOOR_ACTION_CLOSE)) {
                log_door_after_close();
            }
        }
        /* Kịch bản chạy một lần: ngắt kết nối để giải phóng một chỗ kết nối trên
         * Door Node (Door Node cũng tự thôi giữ cửa của Robot này), không quét lại. */
        ble_client_set_auto_rescan(false);
        ble_client_disconnect();
        robot_state_wait(ROBOT_EVT_DISCONNECTED, pdMS_TO_TICKS(5000));
        ESP_LOGI(TAG, "Hoan tat kich ban thu nghiem");
        vTaskDelay(portMAX_DELAY);
#else
        /* Tích hợp thực tế: gọi run_command() từ logic điều hướng của Robot,
         * rồi chờ mất kết nối (hoặc chủ động ngắt) trước khi vòng lại. Nếu CLOSE
         * trả SUCCESS nhưng cửa còn mở (log_door_after_close) thì Robot khác vẫn
         * đang dùng cửa: không cần gửi CLOSE lại. */
        robot_state_wait(ROBOT_EVT_DISCONNECTED, portMAX_DELAY);
#endif
    }
}

void app_main(void)
{
    esp_err_t err;
    int rc;

    /* Khởi tạo NVS: NimBLE lưu bonding, robot_state lưu bộ đếm command_id. */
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

    rc = robot_provision_console_start();
    if (rc != 0) {
        ESP_LOGE(TAG, "Provision console start failed; rc=%d", rc); 
        return; 
    }

    auth_client_init(ROBOT_ID, door_key);

    rc = ble_client_init(ROBOT_DEVICE_NAME);
    if (rc != 0) {
        ESP_LOGE(TAG, "BLE client initialization failed; rc=%d", rc);
        return;
    }

    if (xTaskCreate(robot_task, "robot_task", ROBOT_TASK_STACK, NULL,
                    ROBOT_TASK_PRIORITY, NULL) != pdPASS) {
        ESP_LOGE(TAG, "Cannot create robot task");
        return;
    }

    ble_client_start();

    ESP_LOGI(TAG, "Robot ready: Robot ID=0x%04X, target Door ID=0x%04X, auth retries=%u",
             (unsigned)ROBOT_ID, (unsigned)TARGET_DOOR_ID, (unsigned)ROBOT_AUTH_MAX_RETRIES);
}
