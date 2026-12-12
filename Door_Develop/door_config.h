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
/* Nhiều Robot kết nối đồng thời                                              */
/* -------------------------------------------------------------------------- */

/* Số kết nối BLE đồng thời tối đa (số Robot cùng kết nối với Door Node).
 * PHẢI <= CONFIG_BT_NIMBLE_MAX_CONNECTIONS (có static assert trong ble_server.c).
 * Các kết nối dùng chung băng thông và connection interval của một controller,
 * nên 3-4 là hợp lý cho nguyên mẫu trên ESP32-C6. Khi đủ số này Door Node tạm
 * dừng quảng bá và tự quảng bá lại ngay khi có một Robot ngắt kết nối. */
#ifndef DOOR_MAX_CONNECTIONS
#define DOOR_MAX_CONNECTIONS       3U
#endif

/* Thời gian tối đa từ lúc một thiết bị kết nối đến lúc xác thực xong (ms).
 * Quá hạn mà chưa xác thực thì Door Node chủ động ngắt kết nối, để thiết bị lạ
 * hoặc Robot treo không chiếm mãi một chỗ kết nối. Phải lớn hơn
 * ROBOT_SESSION_TIMEOUT_MS bên Robot (15000) một chút nếu muốn Robot tự ngắt
 * trước; mặc định hai bên bằng nhau, bên nào tới trước thì ngắt. */
#ifndef DOOR_AUTH_TIMEOUT_MS
#define DOOR_AUTH_TIMEOUT_MS       15000U
#endif

/* Chu kỳ kiểm tra hết hạn xác thực (ms). */
#ifndef DOOR_AUTH_CHECK_MS
#define DOOR_AUTH_CHECK_MS         1000U
#endif

/* -------------------------------------------------------------------------- */
/* Xoay khóa Kd                                                               */
/* -------------------------------------------------------------------------- */

/* Thời gian ân hạn (ms): sau khi Door nhận Kd mới, Kd đời trước vẫn được chấp
 * nhận thêm khoảng này để Robot chưa kịp làm mới Kr vẫn xác thực được. Kd cũ chỉ
 * giữ trong RAM nên Door khởi động lại là mất. Ngắn hơn thì thu hồi nhanh hơn,
 * dài hơn thì Robot offline ít bị kẹt hơn. Có thể ghi đè bằng
 * -DDOOR_KD_GRACE_MS=60000 (1 phút, để thử). */
#ifndef DOOR_KD_GRACE_MS
#define DOOR_KD_GRACE_MS           (24UL * 60UL * 60UL * 1000UL)   /* 24 giờ */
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