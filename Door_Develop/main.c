/*
 * Tệp chính khởi chạy ứng dụng Door Node.
 * ESP-IDF v5.5.5 / ESP32-C6 / NimBLE
 *
 * Vai trò trong phiên bản nguyên mẫu hiện tại:
 *   - ESP32-C6 này đóng vai trò Door Node (BLE Peripheral / GATT Server).
 *   - Robot đóng vai trò BLE Central / GATT Client.
 *   - Robot kết nối trực tiếp với Door Node; phiên bản thử nghiệm hai thiết bị
 *     chưa sử dụng API Server hoặc MQTT.
 *   - Các mô-đun: protocol.c (định dạng gói tin), gatt_server.c (dịch vụ GATT),
 *     auth_server.c (xác thực, ACL), door_state.c (trạng thái cửa),
 *     door_control.c (kiểm tra lệnh, chính sách mở/đóng/đảo chiều), door_task.c (tác vụ điều
 *     khiển cửa), ble_server.c (NimBLE, quảng bá, sự kiện kết nối GAP).
 *     Tệp này chỉ khởi tạo các mô-đun theo thứ tự.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "esp_err.h"
#include "esp_log.h"
#include "nvs_flash.h"

#include "door_config.h"
#include "auth_server.h"
#include "door_state.h"
#include "door_control.h"
#include "door_task.h"
#include "ble_server.h"
#include "gateway_link.h"
#include "provision_store.h"
#include "provision_kd.h"
#include "provision_console.h"

#define TAG                         "DOOR_NODE"
#define DEVICE_NAME                 "DOOR-NODE-0001"

/*
 * CHỈ DÙNG KHÓA MẪU ĐỂ THỬ NGHIỆM:
 * Đây là khóa được khai báo khi biên dịch, phục vụ thử nghiệm nguyên mẫu
 * trên hai bo mạch.
 * Thay khóa này bằng một khóa ngẫu nhiên 32 byte, duy nhất và được cấp phát
 * an toàn cho cả Robot được cấp quyền lẫn Door Node tương ứng.
 * Không sử dụng khóa mẫu này trong hệ thống triển khai thực tế.
 * Khóa không được truyền qua BLE; auth_server.c sử dụng khóa để kiểm tra phản hồi
 * xác thực thử thách HMAC-SHA256 do Robot gửi đến.
 */
static const uint8_t demo_door_key[DOOR_KEY_LEN] = {
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F
};

/* Hàm khởi chạy ứng dụng */
void app_main(void)
{
    esp_err_t err;
    int rc;

    /* Khởi tạo NVS, được NimBLE sử dụng để lưu thông tin ghép đôi lâu dài (bonding). */
    err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
        err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);

    /* Khởi tạo trạng thái cửa (hiện mặc định CLOSED, chưa đọc cảm biến). */
    door_state_init();

    /* Trạng thái ban đầu của cửa. Mặc định CLOSED. Đổi đối số đầu để thử trạng
     * thái khác: DOOR_STATE_OPEN, DOOR_STATE_OPENING hoặc DOOR_STATE_CLOSING.
     * LED giả lập tự khớp vì door_task_start() đọc trạng thái này sau đó.
     * Khi có công tắc hành trình thật, thay bằng vị trí đọc được từ cảm biến. */
    door_state_set(DOOR_STATE_CLOSED, DOOR_ERR_NONE);

    /* Khởi tạo mô-đun xác thực trước khi nạp ACL và trước khi Robot kết nối. */
    auth_init(DOOR_NODE_ID);

    /*
     * ACL dùng cho phiên bản nguyên mẫu:
     * Robot có ID 0x0001 được phép OPEN và CLOSE cửa có ID DOOR_NODE_ID.
     * Có thể bổ sung các Robot khác tại đây hoặc nạp danh sách ACL và khóa
     * từ vùng NVS được bảo vệ trong phiên bản phát triển tiếp theo.
     */
    auth_set_mode(DOOR_ACCESS_PRIVATE);
    rc = auth_add_robot(0x0001U, demo_door_key,
                        DOOR_PERMISSION_OPEN | DOOR_PERMISSION_CLOSE);
    if (rc != 0) {
        ESP_LOGE(TAG, "Cannot add demo Robot to Door ACL; rc=%d", rc);
        return;
    }

    rc = auth_add_robot(0x0002U, demo_door_key,
                        DOOR_PERMISSION_OPEN | DOOR_PERMISSION_CLOSE);
    if (rc != 0) {
        ESP_LOGE(TAG, "Cannot add demo Robot 2 to Door ACL; rc=%d", rc);
        return;
    }

    /* Provisioning: đọc Kp/Kd từ NVS; nếu đã có Kd thì auth_server dùng Kr dẫn xuất
     * thay cho khóa mẫu ở trên. Phải gọi SAU auth_init(). */
    if (provision_store_init() != 0) {
        ESP_LOGE(TAG, "Provision store initialization failed");
        return;
    }
    provision_kd_load();

    /* Khởi tạo bộ kiểm tra lệnh và cơ chế đánh thức task điều khiển cửa. */
    rc = door_control_init(DOOR_NODE_ID);
    if (rc != 0) {
        ESP_LOGE(TAG, "Door control initialization failed; rc=%d", rc);
        return;
    }

    /* Khởi tạo BLE: NimBLE, bảo mật, dịch vụ GATT, tên thiết bị, kho bonding. */
    rc = ble_server_init(DEVICE_NAME);
    if (rc != 0) {
        ESP_LOGE(TAG, "BLE server initialization failed; rc=%d", rc);
        return;
    }

    /* Chủ động tách logic điều khiển cơ cấu chấp hành khỏi các hàm callback BLE. */
    rc = door_task_start();
    if (rc != 0) {
        ESP_LOGE(TAG, "Door task start failed; rc=%d", rc);
        return;
    }

    /* Console provisioning trên UART0 (cổng CH343) để Provisioning Station nạp Kp. */
    rc = provision_console_start();
    if (rc != 0) {
        ESP_LOGE(TAG, "Provision console start failed; rc=%d", rc);
        return;
    }

    if (gateway_link_start(DOOR_NODE_ID) != 0) {
        ESP_LOGW(TAG, "Gateway link khong khoi dong duoc; cua van chay BLE");
    }

    ble_server_start();

    ESP_LOGI(TAG, "Door Node ready: Door ID=0x%04X, Robot ACL count initialized",
             (unsigned int)DOOR_NODE_ID);
}