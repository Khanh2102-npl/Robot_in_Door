/*
 * Door Node state
 *
 * Trả lời câu hỏi: "Cửa đang ở trạng thái gì, đang chạy theo hướng nào,
 * những lệnh nào đang chờ cửa tới đích, và Robot nào đang cần cửa mở?"
 *   - Trạng thái cửa (CLOSED / OPENING / OPEN / CLOSING / FAULT) và mã lỗi
 *   - Danh sách lệnh đang chờ (tối đa DOOR_STATE_MAX_PENDING), mỗi lệnh gắn với
 *     Robot sở hữu (command_id chỉ duy nhất trong phạm vi một Robot)
 *   - Danh sách Robot "giữ" cửa mở (holder)
 *   - Quyết định một lệnh mới được xử lý thế nào so với trạng thái hiện tại
 *
 * Quy tắc khi nhận lệnh (lệnh OPEN được ưu tiên ở mọi lúc):
 *
 *   Trạng thái hiện tại   Lệnh OPEN                       Lệnh CLOSE
 *   CLOSED                START (bắt đầu mở)              DONE (đã ở đích)
 *   OPEN                  DONE (đã ở đích)                START (bắt đầu đóng), trừ khi
 *                                                         có Robot KHÁC đang giữ cửa (xem dưới)
 *   OPENING               START hoặc JOIN (mở tiếp)       CANCELLED (lệnh CLOSE bị hủy,
 *                                                         cửa vẫn mở tiếp)
 *   CLOSING               REVERSE (đảo chiều ngay sang    START hoặc JOIN (đóng tiếp)
 *                         OPENING, hủy lệnh CLOSE cũ)
 *   FAULT                 FAULT (từ chối)                 FAULT (từ chối)
 *
 * START nếu chưa có lệnh nào đang điều khiển cửa (ví dụ vừa khởi động ở OPENING),
 * JOIN nếu đã có lệnh đang chạy cùng hướng (chờ chung).
 *
 * Quy tắc "giữ cửa" cho nhiều Robot:
 *   - Robot gửi OPEN được chấp nhận (DONE/JOIN/START/REVERSE) trở thành holder.
 *   - Robot gửi CLOSE (được chấp nhận, hoặc bị CANCELLED) thôi là holder.
 *   - Robot ngắt kết nối thôi là holder (door_state_release). Cửa KHÔNG tự đóng.
 *   - CLOSE khi cửa OPEN mà còn Robot KHÁC đang giữ:
 *       + người gửi là holder -> RELEASED: nhả quyền giữ, cửa vẫn mở, lệnh xong
 *         ngay (ACK chấp nhận + RESULT thành công). Cửa chỉ đóng khi holder cuối
 *         cùng gửi CLOSE.
 *       + người gửi không phải holder -> HELD: từ chối (Door Node báo DOOR_ERR_BUSY).
 *
 * Module này chỉ giữ dữ liệu và quyết định, KHÔNG dùng NimBLE, KHÔNG gửi notify,
 * KHÔNG điều khiển phần cứng. Mọi hàm bảo vệ bằng critical section ngắn vì dữ
 * liệu được đọc/ghi bởi cả NimBLE host task và task điều khiển cửa. Không gọi
 * từ ISR.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_DOOR_STATE_
#define H_DOOR_STATE_

#include <stdbool.h>
#include <stdint.h>

#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Số lệnh tối đa cùng chờ cửa tới đích. */
#define DOOR_STATE_MAX_PENDING   4U

/* Số Robot tối đa cùng giữ cửa mở. */
#define DOOR_STATE_MAX_HOLDERS   8U

/* Ảnh chụp nhất quán của trạng thái tại cùng một thời điểm. */
typedef struct {
    door_state_t state;
    uint8_t fault_code;
    uint32_t active_command_id;     /* lệnh chờ MỚI NHẤT của mọi Robot; 0 = không có */
    uint8_t pending_count;
} door_state_snapshot_t;

/* Tham chiếu một lệnh đang chờ: lệnh thuộc Robot nào. */
typedef struct {
    uint16_t robot_id;
    uint32_t command_id;
} door_cmd_ref_t;

/* Danh sách lệnh (dùng để trả về các lệnh bị hủy / hoàn tất / thất bại). */
typedef struct {
    door_cmd_ref_t items[DOOR_STATE_MAX_PENDING];
    uint8_t count;
} door_pending_list_t;

typedef enum {
    DOOR_ADMIT_INVALID = 0, /* command_id = 0 */
    DOOR_ADMIT_FAULT,       /* cửa đang FAULT: không nhận */
    DOOR_ADMIT_FULL,        /* đã đủ DOOR_STATE_MAX_PENDING lệnh đang chờ */
    DOOR_ADMIT_CANCELLED,   /* lệnh CLOSE khi cửa đang OPENING: bị hủy vì OPEN luôn được ưu tiên */
    DOOR_ADMIT_HELD,        /* lệnh CLOSE từ Robot không giữ cửa, trong khi Robot khác đang giữ: từ chối */
    DOOR_ADMIT_RELEASED,    /* lệnh CLOSE từ holder khi còn holder khác: nhả quyền giữ, cửa vẫn mở */
    DOOR_ADMIT_DONE,        /* cửa đã ở đích: không cần làm gì */
    DOOR_ADMIT_JOIN,        /* đang chạy đúng hướng và đã có lệnh: chờ chung */
    DOOR_ADMIT_START,       /* cần (tiếp tục) chuyển động: phải đánh thức task cửa */
    DOOR_ADMIT_REVERSE      /* đang CLOSING và nhận OPEN: đảo chiều, phải đánh thức task cửa */
} door_admit_t;

/* Đặt về CLOSED, không lỗi, không lệnh chờ, không holder. LƯU Ý: khi có phần
 * cứng, trạng thái ban đầu phải đọc từ công tắc hành trình thay vì giả định
 * cửa đang đóng. */
void door_state_init(void);

void door_state_get_snapshot(door_state_snapshot_t *out);

/* ID của lệnh chờ MỚI NHẤT thuộc robot_id; 0 nếu Robot này không có lệnh chờ.
 * Dùng để Door Status gửi cho từng Robot chỉ chứa lệnh của chính Robot đó. */
uint32_t door_state_active_command_for(uint16_t robot_id);

/* Đặt trạng thái trực tiếp (không đụng tới danh sách lệnh chờ). Chỉ dùng lúc
 * khởi động để thử trạng thái ban đầu khác. Không gửi notify. */
void door_state_set(door_state_t state, uint8_t fault_code);

/* NGUYÊN TỬ: so sánh action với trạng thái hiện tại và cập nhật theo bảng ở đầu
 * file (kể cả danh sách holder). START và REVERSE đưa cửa vào trạng thái
 * OPENING/CLOSING và đặt (robot_id, command_id) làm lệnh chờ duy nhất (REVERSE
 * trả các lệnh cũ, có thể của Robot khác, trong cancelled); JOIN thêm lệnh vào
 * danh sách chờ. CANCELLED, HELD, RELEASED không đổi trạng thái cửa và danh sách
 * lệnh chờ. cancelled có thể là NULL. */
door_admit_t door_state_admit(uint16_t robot_id, uint32_t command_id,
                              door_action_t action, door_pending_list_t *cancelled);

/* NGUYÊN TỬ: Robot không còn giữ cửa (ví dụ đã ngắt kết nối). Không đổi trạng
 * cửa. Trả true nếu Robot này đang là holder. */
bool door_state_release(uint16_t robot_id);

/* Số Robot đang giữ cửa (để log / chẩn đoán). */
uint8_t door_state_holder_count(void);

/* NGUYÊN TỬ: cửa đã tới đích. Nếu trạng thái hiện tại đúng là moving_state
 * (OPENING hoặc CLOSING) thì chuyển sang OPEN/CLOSED, trả toàn bộ lệnh chờ trong
 * completed rồi trả true. Nếu không (hướng đã đổi trong lúc chờ) trả false và
 * không đổi gì. completed có thể là NULL. */
bool door_state_arrive(door_state_t moving_state, door_pending_list_t *completed);

/* NGUYÊN TỬ: chuyển động thất bại. Đặt FAULT + mã lỗi và trả toàn bộ lệnh chờ
 * trong failed (có thể NULL). */
void door_state_fault(uint8_t fault_code, door_pending_list_t *failed);

#ifdef __cplusplus
}
#endif

#endif /* H_DOOR_STATE_ */
