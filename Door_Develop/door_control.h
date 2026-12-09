/*
 * Door Node command control
 *
 * Trả lời câu hỏi: "Lệnh này được xử lý thế nào, và task cửa biết khi nào phải làm việc?"
 *   - Kiểm tra lệnh: door_id, action, xác thực (theo kết nối), lệnh trùng, quyền
 *   - So sánh lệnh với trạng thái cửa hiện tại (door_state_admit): bắt đầu, tiếp
 *     tục, chờ chung, đã ở đích, đảo chiều, hoặc nhả quyền giữ cửa (nhiều Robot)
 *   - Cache lệnh gần nhất CỦA TỪNG ROBOT để Robot gửi lại cùng Command ID không
 *     bị xử lý lặp (command_id chỉ duy nhất trong phạm vi một Robot)
 *   - Báo cho task cửa (đánh thức) và nhận kết quả thực tế từ task cửa
 *
 * Module này KHÔNG dùng NimBLE và KHÔNG điều khiển phần cứng. Khi cần báo cho
 * Robot (trạng thái đổi, lệnh xong), nó gọi listener do gatt_server đăng ký.
 *
 * Phân luồng:
 *   - door_control_submit / reject / release_robot: chỉ gọi từ callback BLE
 *     (NimBLE host task), vì cache lệnh trùng không có khóa.
 *   - door_control_wait / arrived / failed: gọi từ task điều khiển cửa.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_DOOR_CONTROL_
#define H_DOOR_CONTROL_

#include <stdbool.h>
#include <stdint.h>

#include "freertos/FreeRTOS.h"
#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Kết quả xử lý một lệnh, để gatt_server đóng gói thành ACK. */
typedef struct {
    uint8_t ack_status;         /* DOOR_ACK_ACCEPTED hoặc DOOR_ACK_REJECTED */
    uint8_t error_code;         /* DOOR_ERR_* */
    bool    notify_status;      /* true: nên gửi Door Status sau ACK */
    bool    done_immediately;   /* true: lệnh xong ngay, nên gửi RESULT thành công sau ACK */
} door_ack_t;

/* Hàm gatt_server đăng ký để được báo khi cần gửi notify cho Robot.
 * on_state_changed: trạng thái cửa đổi, gửi Door Status cho MỌI Robot đã xác thực.
 * on_command_done:  RESULT của một lệnh, chỉ gửi cho Robot sở hữu lệnh (robot_id). */
typedef struct {
    void (*on_state_changed)(void);
    void (*on_command_done)(uint16_t robot_id, uint32_t command_id,
                            bool success, uint8_t error_code);
} door_control_listener_t;

/* Tạo semaphore đánh thức task cửa và đặt lại cache. door_id là ID của Door
 * Node này. Trả 0 nếu OK. */
int  door_control_init(uint16_t door_id);

/* listener được sao chép; truyền NULL để gỡ. */
void door_control_set_listener(const door_control_listener_t *listener);

/* -------------------------------------------------------------------------- */
/* Phía BLE                                                                   */
/* -------------------------------------------------------------------------- */

/* conn_handle là kết nối BLE vừa gửi lệnh; module dùng nó để biết Robot nào đã
 * xác thực trên kết nối đó.
 *
 * Kiểm tra lần lượt: door_id/action/command_id hợp lệ -> đã xác thực -> lệnh trùng
 * (trả lại ACK đã lưu) -> quyền -> so sánh với trạng thái cửa:
 *   - FAULT: từ chối BUSY.  - đủ lệnh chờ: từ chối QUEUE_FULL.
 *   - đã ở đích: chấp nhận, done_immediately = true.
 *   - đang chạy đúng hướng: chấp nhận, chờ chung với lệnh đang chạy.
 *   - đứng yên ở phía đối diện hoặc cần tiếp tục: chấp nhận, đánh thức task cửa.
 *   - đang CLOSING mà nhận OPEN: chấp nhận, đảo chiều ngay; các lệnh CLOSE cũ (kể
 *     cả của Robot khác) nhận RESULT thất bại với DOOR_ERR_CANCELLED (qua
 *     listener) trước khi hàm trả về.
 *   - đang OPENING mà nhận CLOSE: OPEN được ưu tiên nên lệnh CLOSE bị từ chối
 *     ngay bằng ACK với DOOR_ERR_CANCELLED, cửa vẫn mở tiếp.
 *   - CLOSE khi cửa OPEN mà còn Robot KHÁC đang giữ cửa:
 *       + người gửi cũng là holder: chấp nhận, done_immediately = true. Chỉ nhả
 *         quyền giữ, cửa vẫn mở (Robot đọc Door Status để biết).
 *       + người gửi không phải holder: từ chối DOOR_ERR_BUSY. */
door_ack_t door_control_submit(uint16_t conn_handle, const door_command_t *command);

/* Từ chối lệnh. Chỉ lưu vào cache khi kết nối đã xác thực (robot_id lấy từ phiên
 * của kết nối, không tin robot_id trong packet), để Robot chưa xác thực không
 * "đầu độc" cache của Robot khác. Dùng khi packet sai định dạng nên không có
 * door_command_t hợp lệ. */
door_ack_t door_control_reject(uint16_t conn_handle, uint32_t command_id, door_error_t error);

/* Robot đã ngắt kết nối: thôi giữ cửa. Cửa không tự đóng. Gọi từ NimBLE host
 * task khi disconnect (chỉ khi Robot không còn kết nối nào đã xác thực). */
void door_control_release_robot(uint16_t robot_id);

/* -------------------------------------------------------------------------- */
/* Phía task điều khiển cửa                                                   */
/* -------------------------------------------------------------------------- */

/* Chờ tới khi có việc mới (lệnh bắt đầu hoặc đảo chiều) hoặc hết thời gian.
 * Trả true nếu được đánh thức, false nếu hết thời gian. Không gọi trong callback BLE. */
bool door_control_wait(TickType_t wait_ticks);

/* Gọi khi cửa đã tới đích của chuyển động moving_state (OPENING hoặc CLOSING):
 * cập nhật trạng thái, báo Status và RESULT thành công cho mọi lệnh đang chờ.
 * Trả false (không làm gì) nếu hướng đã đổi trong lúc chờ. */
bool door_control_arrived(door_state_t moving_state);

/* Gọi khi chuyển động thất bại (lỗi, hết giờ): cửa sang FAULT với error_code,
 * báo Status và RESULT thất bại cho mọi lệnh đang chờ. */
void door_control_failed(uint8_t error_code);

#ifdef __cplusplus
}
#endif

#endif /* H_DOOR_CONTROL_ */
