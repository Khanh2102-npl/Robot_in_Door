/*
 * Door Node authentication / access control
 *
 * Trả lời câu hỏi: "Robot này có được phép không?"
 *   - Danh sách Robot được cấp quyền (ACL) cùng khóa HMAC và quyền OPEN/CLOSE
 *   - Chế độ truy cập PUBLIC / PRIVATE
 *   - Challenge-response HMAC-SHA256 và trạng thái "đã xác thực" CỦA TỪNG KẾT NỐI
 *
 * Hỗ trợ nhiều kết nối đồng thời: mỗi conn_handle có một phiên riêng (challenge
 * riêng, robot_id đã xác thực riêng, thời điểm kết nối riêng). Mỗi robot_id chỉ
 * được xác thực trên MỘT kết nối: xác thực thành công trên kết nối mới sẽ thu hồi
 * kết nối cũ.
 *
 * Module này KHÔNG dùng NimBLE và KHÔNG gửi notify, cũng không tự ngắt kết nối.
 * Nó chỉ báo cho gatt_server biết kết nối nào cần ngắt (replaced_conn, expired).
 * Bảng phiên được bảo vệ bằng critical section ngắn vì được đọc từ NimBLE host
 * task, task cửa (khi gửi RESULT) và esp_timer (kiểm tra hết hạn xác thực).
 *
 * Các hàm provisioning (set_mode, add_robot, clear_robots) vẫn chỉ nên gọi từ
 * app_main trước khi BLE chạy.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_AUTH_SERVER_
#define H_AUTH_SERVER_

#include <stdbool.h>
#include <stdint.h>

#include "door_config.h"
#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DOOR_KEY_LEN        32U
#define DOOR_MAX_ROBOTS      8U

/* Giá trị "không có kết nối" (= BLE_HS_CONN_HANDLE_NONE). */
#define AUTH_CONN_NONE      0xFFFFU

void auth_init(uint16_t door_id);

/* Tạo / xóa phiên của một kết nối. auth_on_connect trả 0 nếu OK, -1 nếu bảng
 * phiên đã đầy (caller nên ngắt kết nối đó). Thời điểm kết nối được ghi lại để
 * tính hết hạn xác thực. */
int  auth_on_connect(uint16_t conn_handle);
void auth_on_disconnect(uint16_t conn_handle);

/* Tạo challenge mới cho kết nối này (thay challenge cũ của CHÍNH kết nối này,
 * không ảnh hưởng kết nối khác). Trả 0 nếu OK, -1 nếu kết nối không có phiên. */
int  auth_generate_challenge(uint16_t conn_handle, uint32_t *session_id,
                             uint8_t nonce[DOOR_NONCE_LEN]);

/* Kiểm tra phản hồi của Robot với challenge của kết nối này. Kết quả:
 *   DOOR_ERR_NONE       thành công (phiên được ghi nhận, challenge bị hủy)
 *   DOOR_ERR_INVALID    kết nối chưa có challenge đang chờ
 *   DOOR_ERR_AUTH       sai session_id, robot_id = 0 hoặc HMAC không khớp
 *   DOOR_ERR_PERMISSION chế độ PRIVATE và Robot không có trong ACL
 *   DOOR_ERR_INTERNAL   chưa auth_init, tham số NULL hoặc kết nối không có phiên
 * Nếu robot_id này đang xác thực trên một kết nối KHÁC, kết nối đó bị thu hồi
 * xác thực và *replaced_conn nhận conn_handle của nó (caller nên ngắt kết nối
 * đó); ngược lại *replaced_conn = AUTH_CONN_NONE. replaced_conn có thể là NULL. */
door_error_t auth_verify_response(uint16_t conn_handle, uint16_t robot_id,
                                  uint32_t session_id,
                                  const uint8_t hmac[DOOR_HMAC_LEN],
                                  uint16_t *replaced_conn);

/* true nếu kết nối này đã xác thực đúng robot_id này. */
bool     auth_is_authenticated(uint16_t conn_handle, uint16_t robot_id);

/* robot_id đã xác thực trên kết nối này; 0 nếu chưa xác thực. */
uint16_t auth_get_robot_id(uint16_t conn_handle);

/* Kết nối đang xác thực robot_id này; AUTH_CONN_NONE nếu không có. */
uint16_t auth_find_conn(uint16_t robot_id);

/* Liệt kê các kết nối đã xác thực, trả về số lượng. */
uint8_t  auth_list_authenticated(uint16_t conns[DOOR_MAX_CONNECTIONS]);

/* Liệt kê các kết nối CHƯA xác thực mà đã quá timeout_ms kể từ lúc kết nối.
 * Mỗi kết nối chỉ được báo MỘT lần (để không ngắt lặp lại trong lúc chờ sự kiện
 * disconnect). Trả về số lượng; caller chịu trách nhiệm ngắt các kết nối này. */
uint8_t  auth_list_expired(uint32_t timeout_ms, uint16_t conns[DOOR_MAX_CONNECTIONS]);

/* true nếu robot_id được phép thực hiện action. PUBLIC: luôn true. */
bool auth_has_permission(uint16_t robot_id, door_action_t action);

door_access_mode_t auth_get_mode(void);
void auth_set_mode(door_access_mode_t mode);   /* đồng thời hủy mọi phiên đã xác thực */

int  auth_add_robot(uint16_t robot_id, const uint8_t key[DOOR_KEY_LEN],
                    uint8_t permission_mask);
void auth_clear_robots(void);

/* Kd của Door (32 byte), nạp từ provisioning (provision_kd.c).
 * Khi đã có Kd, khóa HMAC của mỗi Robot là Kr = HMAC-SHA256(Kd, "robot" | robot_id
 * LE16) do Door tự tính; key lưu trong ACL bị bỏ qua. ACL vẫn dùng để xét quyền
 * OPEN/CLOSE. Chưa có Kd thì dùng key trong ACL như cũ (chế độ thử nghiệm).
 * auth_set_kd và auth_clear_kd thu hồi mọi phiên đã xác thực. An toàn khi gọi từ
 * task khác NimBLE host task. */
/* Khi auth_set_kd được gọi lúc ĐÃ có Kd (xoay khóa), Kd cũ được giữ trong RAM
 * thêm DOOR_KD_GRACE_MS (door_config.h): Robot còn giữ Kr đời trước vẫn xác thực được. Hết hạn
 * hoặc Door khởi động lại thì Kd cũ bị xóa. Có thể ghi đè bằng -DDOOR_KD_GRACE_MS=... */
void auth_set_kd(const uint8_t kd[DOOR_KEY_LEN]);
void auth_clear_kd(void);
bool auth_has_kd(void);

#ifdef __cplusplus
}
#endif

#endif /* H_AUTH_SERVER_ */