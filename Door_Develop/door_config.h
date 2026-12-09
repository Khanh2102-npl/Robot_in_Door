/*
 * Door Node configuration
 *
 * Nơi duy nhất chứa các hằng số cấu hình riêng của từng Door Node. Các module
 * khác include file này thay vì tự định nghĩa lại hoặc lấy từ header của module
 * không liên quan.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_DOOR_CONFIG_
#define H_DOOR_CONFIG_

/* ID của Door Node này. Thay đổi cho đúng cấu hình Robot/Door Node của hệ thống.
 * Có thể ghi đè khi biên dịch bằng -DDOOR_NODE_ID=0x0002U. */
#ifndef DOOR_NODE_ID
#define DOOR_NODE_ID               0x0001U
#endif

/* -------------------------------------------------------------------------- */
/* Giả lập phần cứng cửa (CHỈ ĐỂ TEST luồng BLE khi chưa có cửa thật)         */
/* -------------------------------------------------------------------------- */

/* 1: door_task KHÔNG điều khiển gì cả. Nó chờ DOOR_SIM_MOVE_TIME_MS rồi báo cửa
 *    đã tới đích, như thể cửa chuyển động bình thường.
 * 0: dùng code phần cứng thật. Hiện chưa có, nên mọi lệnh bị báo FAULT với mã
 *    DOOR_ERR_HARDWARE (hành vi an toàn, không báo SUCCESS giả).
 * PHẢI đặt 0 khi nối phần cứng thật hoặc khi triển khai thực tế.
 * Có thể ghi đè khi biên dịch bằng -DDOOR_SIMULATE_HW=0. */
#ifndef DOOR_SIMULATE_HW
#define DOOR_SIMULATE_HW           1
#endif

/* Thời gian "cửa chuyển động" khi giả lập (ms). Trong khoảng này trạng thái là
 * OPENING/CLOSING nên các lệnh khác bị từ chối BUSY, đủ thời gian để test. */
#ifndef DOOR_SIM_MOVE_TIME_MS
#define DOOR_SIM_MOVE_TIME_MS      5000U
#endif

/* Chèn lỗi giả lập: lệnh thứ N, 2N, 3N... (tính theo thứ tự được thực thi kể từ
 * lúc khởi động) sẽ thất bại với FAULT + DOOR_ERR_HARDWARE. 0 = không chèn lỗi. */
#ifndef DOOR_SIM_FAIL_EVERY_N
#define DOOR_SIM_FAIL_EVERY_N      0U
#endif

/* -------------------------------------------------------------------------- */
/* LED biểu diễn trạng thái cửa khi giả lập (xem door_led.h)                  */
/* -------------------------------------------------------------------------- */

/* Chân GPIO nối LED. ĐỔI cho đúng dây của bạn. Tránh các chân strapping
 * (GPIO4, 5, 8, 9, 15) và LED RGB sẵn trên board (GPIO8 trên DevKitC-1). */
#ifndef DOOR_LED1_GPIO
#define DOOR_LED1_GPIO             2   /* bit 0 (thấp nhất) của mã trạng thái */
#endif
#ifndef DOOR_LED2_GPIO
#define DOOR_LED2_GPIO             3   /* bit 1 */
#endif
#ifndef DOOR_LED3_GPIO
#define DOOR_LED3_GPIO             6   /* bit 2 (cao nhất); sáng cả 3 LED = FAULT */
#endif

/* Mức GPIO làm LED sáng: 1 = nối LED từ GPIO xuống GND (sáng khi GPIO cao),
 * 0 = nối LED từ nguồn 3.3V vào GPIO (sáng khi GPIO thấp). Luôn dùng điện trở
 * hạn dòng (khoảng 330 ohm đến 1 kohm) cho mỗi LED. */
#ifndef DOOR_LED_ACTIVE_LEVEL
#define DOOR_LED_ACTIVE_LEVEL      1U
#endif

#endif /* H_DOOR_CONFIG_ */