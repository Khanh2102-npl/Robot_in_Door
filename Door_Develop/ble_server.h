/*
 * Door Node BLE server (BLE Peripheral)
 *
 * Trả lời câu hỏi: "Door Node có xuất hiện và kết nối được với Robot không?"
 *   - Khởi tạo NimBLE (port, host, bảo mật Secure Connections + bonding)
 *   - Quảng bá (advertising) UUID của Door Service và tên thiết bị
 *   - Nhận các sự kiện GAP (connect, disconnect, subscribe, MTU...) và chuyển
 *     connect/disconnect cho gatt_server
 *
 * Module này không biết gì về lệnh, xác thực hay trạng thái cửa. Dịch vụ GATT
 * do gatt_server (gatt_server.c) cung cấp và được đăng ký ngay trong ble_server_init().
 *
 * Thứ tự gọi trong app_main:
 *   1. nvs_flash_init()  (NimBLE lưu thông tin bonding vào NVS)
 *   2. door_state_init(), auth_init(), door_control_init()
 *   3. ble_server_init()
 *   4. ble_server_start()
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_BLE_SERVER_
#define H_BLE_SERVER_

#ifdef __cplusplus
extern "C" {
#endif

/* Độ dài tối đa của tên thiết bị (không tính ký tự kết thúc). */
#define BLE_SERVER_NAME_MAX_LEN   31U

/* Khởi tạo NimBLE, cấu hình bảo mật, đăng ký dịch vụ GATT, đặt tên thiết bị và
 * khởi tạo kho bonding. device_name được sao chép lại.
 * Trả 0 nếu thành công, khác 0 nếu lỗi (đã ghi log). */
int ble_server_init(const char *device_name);

/* Chạy NimBLE host task. Việc quảng bá tự bắt đầu khi host đồng bộ xong và
 * tự bắt đầu lại sau mỗi lần ngắt kết nối. */
void ble_server_start(void);

#ifdef __cplusplus
}
#endif

#endif /* H_BLE_SERVER_ */