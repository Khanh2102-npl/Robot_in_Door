/*
 * Door Node actuator task
 *
 * Trả lời câu hỏi: "Ai thực sự làm cho cửa chuyển động?"
 *
 * Task này lấy lệnh từ hàng đợi của door_control, điều khiển cơ cấu chấp hành,
 * rồi báo trạng thái và kết quả THỰC TẾ qua door_control_set_state() và
 * door_control_complete(). Toàn bộ code phần cứng của cửa nằm ở đây (hoặc ở
 * lớp phần cứng mà task này gọi), tách biệt hoàn toàn với BLE.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_DOOR_TASK_
#define H_DOOR_TASK_

#ifdef __cplusplus
extern "C" {
#endif

/* Tạo task điều khiển cửa. Phải gọi sau door_control_init().
 * Trả 0 nếu thành công, khác 0 nếu không tạo được task (đã ghi log). */
int door_task_start(void);

#ifdef __cplusplus
}
#endif

#endif /* H_DOOR_TASK_ */