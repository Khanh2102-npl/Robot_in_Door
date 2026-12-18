/*
 * Robot BLE client (BLE Central)
 *
 * Trả lời câu hỏi: "Robot tìm thấy và kết nối được với Door Node không?"
 *   - Khởi tạo NimBLE (port, host, kho bonding)
 *   - Theo NHIỆM VỤ: ble_client_connect_door(door_id) quét, kết nối Door đó rồi
 *     điều phối phiên:
 *       (xin Kr nếu chưa có) -> discover -> đọc Door Info (kiểm tra door_id)
 *       -> subscribe notify -> xác thực (auth_client) -> đọc Door Status -> READY
 *   - Xác thực sai (DOOR_ERR_AUTH) lần đầu: ngắt kết nối, xin Kr mới từ server
 *     (kr_client), kết nối lại. Sai lần hai thì báo ROBOT_EVT_AUTH_GIVEUP.
 *   - Nhận sự kiện GAP và chuyển notify cho gatt_client, kết quả cho robot_state
 *   - Gửi Command xuống Door Node
 *
 * Thứ tự gọi trong app_main:
 *   1. nvs_flash_init()
 *   2. robot_state_init(), auth_client_init(), kr_client_init()
 *   3. ble_client_init()
 *   4. ble_client_start()   (chỉ chạy host; KHÔNG tự quét nữa)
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

/* Bắt đầu nhiệm vụ qua Door door_id: lấy Kr của Door (xin server nếu chưa có),
 * quét và kết nối. Kết quả báo qua robot_state: ROBOT_EVT_READY (đã xác thực) hoặc
 * ROBOT_EVT_AUTH_GIVEUP (không xin được Kr hoặc xác thực lỗi quá giới hạn).
 * Trả 0 nếu đã bắt đầu; BLE_HS_ENOTSYNCED nếu host chưa sẵn sàng (thử lại sau);
 * BLE_HS_EBUSY nếu đang có nhiệm vụ khác. Gọi từ task ứng dụng. */
int  ble_client_connect_door(uint16_t door_id);

/* Kết thúc / hủy nhiệm vụ: ngừng quét, hủy kết nối đang thiết lập, ngắt kết nối
 * hiện tại và tắt tự quét lại. Không chặn; chờ ROBOT_EVT_DISCONNECTED nếu cần. */
void ble_client_cancel(void);

/* true (mặc định khi bắt đầu nhiệm vụ): tự quét lại sau khi mất kết nối / kết nối
 * thất bại. ble_client_connect_door() luôn đặt lại true. */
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