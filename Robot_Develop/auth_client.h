/*
 * Robot authentication client
 *
 * Trả lời câu hỏi: "Robot chứng minh mình được phép với Door Node như thế nào?"
 *   - Đọc Auth Challenge (session_id + nonce) từ Door Node
 *   - Tính HMAC-SHA256(Kr, robot_id | door_id | nonce | session_id) bằng
 *     đúng protocol_build_auth_input() của Door Node
 *   - Ghi Auth Response và chờ AUTH_RESULT (notify) từ Door Node
 *
 * Khóa (Kr của từng Door, lấy từ API Server qua kr_client) không bao giờ được gửi qua
 * BLE. Phần tính HMAC không phụ thuộc NimBLE (auth_client_compute_hmac) nên có thể test
 * độc lập.
 *
 * Callback chạy trong NimBLE host task. Hết thời gian chờ do ble_client xử lý.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_AUTH_CLIENT_
#define H_AUTH_CLIENT_

#include <stdbool.h>
#include <stdint.h>

#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DOOR_KEY_LEN        32U

/* accepted = true nếu Door Node chấp nhận. Khi từ chối, error cho biết lý do
 * (DOOR_ERR_AUTH, DOOR_ERR_PERMISSION, ...); lỗi phía Robot/BLE dùng
 * DOOR_ERR_INTERNAL hoặc DOOR_ERR_INVALID. */
typedef void (*auth_client_done_cb_t)(uint16_t conn_handle, bool accepted, door_error_t error);

/* Lưu robot_id. key có thể là NULL (chưa có khóa: phải gọi auth_client_set_key trước khi
 * auth_client_start). Nếu không NULL thì là khóa mặc định (chế độ thử nghiệm dùng khóa
 * mẫu, ROBOT_USE_SERVER_KR = 0). Gọi trước khi chạy BLE. */
void auth_client_init(uint16_t robot_id, const uint8_t key[DOOR_KEY_LEN]);

/* Đặt khóa dùng cho lần xác thực kế tiếp (Kr của Door sắp kết nối). */
void auth_client_set_key(const uint8_t key[DOOR_KEY_LEN]);

/* Tính HMAC của challenge cho robot_id đã khởi tạo. Trả 0 nếu OK. */
int  auth_client_compute_hmac(const auth_challenge_t *challenge, uint8_t out[DOOR_HMAC_LEN]);

/* Bắt đầu một lần xác thực với Door door_id trên kết nối đã subscribe notify. Challenge
 * từ Door khác door_id bị từ chối. Trả 0 nếu đã bắt đầu. */
int  auth_client_start(uint16_t conn_handle, uint16_t door_id, auth_client_done_cb_t cb);

/* ble_client chuyển gói AUTH_RESULT nhận được vào đây. */
void auth_client_on_result(const door_response_t *response);

/* Hủy lần xác thực đang chạy (mất kết nối); không gọi callback. */
void auth_client_abort(void);

#ifdef __cplusplus
}
#endif

#endif /* H_AUTH_CLIENT_ */