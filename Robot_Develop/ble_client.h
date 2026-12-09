/*
 * Robot BLE client (BLE Central)
 *
 * Trả lời câu hỏi: "Robot tìm thấy và kết nối được với Door Node không?"
 *   - Khởi tạo NimBLE (port, host, kho bonding)
 *   - Quét tìm UUID Door Service, kết nối Door Node
 *   - Điều phối phiên sau khi kết nối:
 *       discover -> đọc Door Info (kiểm tra door_id) -> subscribe notify
 *       -> xác thực (auth_client) -> đọc Door Status -> READY
 *   - Nhận sự kiện GAP và chuyển notify cho gatt_client, kết quả cho robot_state
 *   - Gửi Command xuống Door Node
 *
 * Thứ tự gọi trong app_main:
 *   1. nvs_flash_init()
 *   2. robot_state_init(), auth_client_init()
 *   3. ble_client_init()
 *   4. ble_client_start()   (tự quét khi host đồng bộ xong)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_BLE_CLIENT_
#define H_BLE_CLIENT_

#include <stdbool.h>

#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Trả 0 nếu thành công, khác 0 nếu lỗi (đã ghi log). */
int  ble_client_init(const char *device_name);

/* Chạy NimBLE host task. */
void ble_client_start(void);

/* true (mặc định): tự quét lại sau khi mất kết nối / kết nối thất bại. */
void ble_client_set_auto_rescan(bool enable);

/* Ngắt kết nối hiện tại (nếu có). */
int  ble_client_disconnect(void);

/* Ghi Command xuống Door Node. Chỉ gọi khi robot_state ở READY, từ task ứng
 * dụng (không phải từ callback BLE). Gửi lại cùng command_id là hợp lệ: Door
 * Node nhận biết lệnh trùng và trả lại ACK cũ. Trả 0 nếu đã gửi; ACK và
 * RESULT đến sau qua robot_state. */
int  ble_client_send_command(const door_command_t *command);

#ifdef __cplusplus
}
#endif

#endif /* H_BLE_CLIENT_ */
