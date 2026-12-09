/*
 * Door Node authentication / access control
 *
 * Trả lời câu hỏi: "Robot này có được phép không?"
 *   - Danh sách Robot được cấp quyền (ACL) cùng khóa HMAC và quyền OPEN/CLOSE
 *   - Chế độ truy cập PUBLIC / PRIVATE
 *   - Challenge-response HMAC-SHA256 và trạng thái "đã xác thực" của kết nối hiện tại
 *
 * Module này KHÔNG dùng NimBLE và KHÔNG gửi notify. Nó chỉ trả mã kết quả;
 * gatt_server mới là nơi gửi kết quả cho Robot. Nhờ vậy có thể test độc lập.
 *
 * Luồng gọi: auth_init() -> (auth_set_mode / auth_add_robot) -> chạy.
 * Các hàm provisioning (set_mode, add_robot, clear_robots) hiện được gọi từ
 * app_main trước khi BLE chạy. Nếu sau này gọi chúng lúc đang chạy từ task
 * khác NimBLE host task, cần thêm mutex trong module này.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_AUTH_SERVER_
#define H_AUTH_SERVER_

#include <stdbool.h>
#include <stdint.h>

#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DOOR_KEY_LEN        32U
#define DOOR_MAX_ROBOTS      8U

/* -------------------------------------------------------------------------- */
/* Khởi tạo và vòng đời kết nối                                               */
/* -------------------------------------------------------------------------- */

/* Phải gọi đầu tiên. Xóa toàn bộ ACL, đặt chế độ PRIVATE, ghi nhớ door_id
 * dùng khi tính HMAC. */
void auth_init(uint16_t door_id);

/* Xóa phiên xác thực và challenge đang chờ. */
void auth_on_connect(void);
void auth_on_disconnect(void);

/* -------------------------------------------------------------------------- */
/* Challenge - response                                                       */
/* -------------------------------------------------------------------------- */

/* Tạo challenge mới (session_id khác 0 + nonce ngẫu nhiên) và ghi nhớ để
 * đối chiếu. Mỗi lần gọi sẽ thay challenge cũ. */
void auth_generate_challenge(uint32_t *session_id, uint8_t nonce[DOOR_NONCE_LEN]);

/* Kiểm tra phản hồi của Robot với challenge đang chờ. Kết quả:
 *   DOOR_ERR_NONE       xác thực thành công (phiên được ghi nhận, challenge bị hủy)
 *   DOOR_ERR_INVALID    chưa có challenge nào đang chờ (Robot chưa đọc Challenge)
 *   DOOR_ERR_AUTH       sai session_id, robot_id = 0 hoặc HMAC không khớp
 *   DOOR_ERR_PERMISSION chế độ PRIVATE và Robot không có trong ACL
 *   DOOR_ERR_INTERNAL   module chưa auth_init hoặc tham số NULL
 * Ở chế độ PUBLIC không kiểm tra ACL và HMAC, chỉ cần đúng session_id.
 * Mọi kết quả khác NONE đều đặt trạng thái về "chưa xác thực". */
door_error_t auth_verify_response(uint16_t robot_id, uint32_t session_id,
                                  const uint8_t hmac[DOOR_HMAC_LEN]);

/* -------------------------------------------------------------------------- */
/* Truy vấn cho door_control / gatt_server                                    */
/* -------------------------------------------------------------------------- */

/* true nếu kết nối hiện tại đã xác thực đúng robot_id này. */
bool auth_is_authenticated(uint16_t robot_id);

/* true nếu robot_id được phép thực hiện action. PUBLIC: luôn true.
 * PRIVATE: phải có trong ACL và có đúng bit quyền. */
bool auth_has_permission(uint16_t robot_id, door_action_t action);

/* -------------------------------------------------------------------------- */
/* Cấu hình / provisioning                                                    */
/* -------------------------------------------------------------------------- */
door_access_mode_t auth_get_mode(void);
void auth_set_mode(door_access_mode_t mode);   /* đồng thời hủy phiên đã xác thực */

/* Thêm hoặc cập nhật Robot. Trả 0 nếu thành công, -1 nếu tham số sai hoặc ACL đầy. */
int  auth_add_robot(uint16_t robot_id, const uint8_t key[DOOR_KEY_LEN],
                    uint8_t permission_mask);
void auth_clear_robots(void);

#ifdef __cplusplus
}
#endif

#endif /* H_AUTH_SERVER_ */