/*
 * Tệp chính khởi chạy ứng dụng Robot.
 * ESP-IDF / NimBLE
 *
 * Vai trò trong phiên bản nguyên mẫu hiện tại:
 *   - Robot là BLE Central / GATT Client; Door Node là BLE Peripheral / GATT Server.
 *   - Robot kết nối trực tiếp với Door Node (chưa dùng API Server hoặc MQTT).
 *   - Các mô-đun: protocol.c (định dạng gói tin, dùng chung với Door Node),
 *     ble_client.c (scan, kết nối, điều phối phiên), gatt_client.c (khám phá và
 *     truy cập GATT), auth_client.c (xác thực HMAC), robot_state.c (trạng thái
 *     Robot). Tệp này chỉ khởi tạo các mô-đun theo thứ tự và chạy kịch bản thử
 *     nghiệm (robot_task).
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

#define TAG                 "ROBOT"
#define ROBOT_TASK_STACK    4096
#define ROBOT_TASK_PRIORITY 5

static const uint8_t door_key[DOOR_KEY_LEN] = ROBOT_DOOR_KEY_INIT;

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
        ESP_LOGE(TAG, "Door Node tu choi lenh id=%lu, error=%u",
                 (unsigned long)command.command_id, (unsigned)snap.ack_error);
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
        ESP_LOGE(TAG, "Lenh id=%lu THAT BAI, error=%u",
                 (unsigned long)command.command_id, (unsigned)snap.result_error);
        return false;
    }
    ESP_LOGI(TAG, "Lenh id=%lu THANH CONG", (unsigned long)command.command_id);
    return true;
}

/* Task ứng dụng: chờ phiên sẵn sàng rồi thực hiện kịch bản thử nghiệm. */
static void robot_task(void *arg)
{
    (void)arg;

    for (;;) {
        robot_state_wait(ROBOT_EVT_READY, portMAX_DELAY);
        ESP_LOGI(TAG, "Da xac thuc voi Door Node 0x%04X", (unsigned)TARGET_DOOR_ID);

#if ROBOT_DEMO_AUTO_COMMAND
        if (run_command(DOOR_ACTION_OPEN)) {
            vTaskDelay(pdMS_TO_TICKS(ROBOT_DEMO_HOLD_MS));
            (void)run_command(DOOR_ACTION_CLOSE);
        }
        /* Kịch bản chạy một lần: ngắt kết nối để giải phóng Door Node, không quét lại. */
        ble_client_set_auto_rescan(false);
        ble_client_disconnect();
        robot_state_wait(ROBOT_EVT_DISCONNECTED, pdMS_TO_TICKS(5000));
        ESP_LOGI(TAG, "Hoan tat kich ban thu nghiem");
        vTaskDelay(portMAX_DELAY);
#else
        /* Tích hợp thực tế: gọi run_command() từ logic điều hướng của Robot,
         * rồi chờ mất kết nối (hoặc chủ động ngắt) trước khi vòng lại. */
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

    ESP_LOGI(TAG, "Robot ready: Robot ID=0x%04X, target Door ID=0x%04X",
             (unsigned)ROBOT_ID, (unsigned)TARGET_DOOR_ID);
}
