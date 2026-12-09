/*
 * Door Node LED display (dùng để giả lập cửa khi chưa có phần cứng thật)
 *
 * Ba LED biểu diễn trạng thái cửa bằng mã nhị phân. Thứ tự đọc: LED3 LED2 LED1
 * (LED1 là bit thấp nhất).
 *
 *   Trạng thái cửa               LED3  LED2  LED1
 *   DOOR_STATE_CLOSED  (0x00)     0     0     0
 *   DOOR_STATE_OPENING (0x01)     0     0     1
 *   DOOR_STATE_OPEN    (0x02)     0     1     0
 *   DOOR_STATE_CLOSING (0x03)     0     1     1
 *   DOOR_STATE_FAULT   (0x04)     1     1     1
 *
 * Ví dụ: ban đầu CLOSED, nhận OPEN thành công rồi CLOSE thành công thì LED đi
 * qua: 000 - 001 - 010 - 011 - 000.
 *
 * Giá trị trạng thái không hợp lệ cũng hiển thị 111 như FAULT.
 * Chân GPIO và mức kích hoạt cấu hình trong door_config.h.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_DOOR_LED_
#define H_DOOR_LED_

#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Cấu hình 3 chân GPIO làm ngõ ra và tắt hết LED (hiển thị CLOSED, 000).
 * Trả 0 nếu thành công, -1 nếu lỗi. Khi lỗi, door_led_show() không làm gì. */
int door_led_init(void);

/* Hiển thị mã LED của trạng thái cửa. Bỏ qua nếu chưa khởi tạo thành công. */
void door_led_show(door_state_t state);

#ifdef __cplusplus
}
#endif

#endif /* H_DOOR_LED_ */