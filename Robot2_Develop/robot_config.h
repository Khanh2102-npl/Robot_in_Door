/*
 * Robot 2 configuration (tương ứng robot_config.h của Robot 1)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_ROBOT_CONFIG_
#define H_ROBOT_CONFIG_

/* ID của Robot này (phải có trong ACL của Door Node, khác 0). */
#ifndef ROBOT_ID
#define ROBOT_ID                    0x0002U
#endif

/* Door Node đích. */
#ifndef TARGET_DOOR_ID
#define TARGET_DOOR_ID              0x0001U
#endif

#define ROBOT_DEVICE_NAME           "ROBOT-0002"

/*
 * CHỈ DÙNG KHÓA MẪU ĐỂ THỬ NGHIỆM: trùng với demo_robot_02_key trong main.c
 * của Door Node. Khi triển khai thật phải thay bằng khóa ngẫu nhiên 32 byte.
 */
#define ROBOT_DOOR_KEY_INIT {                                   \
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,             \
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,             \
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,             \
    0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F }

/* ATT MTU tối thiểu: Auth Response dài 39 byte, ghi cần MTU >= 39 + 3. */
#define ROBOT_MIN_ATT_MTU           42U

/* Nhỏ hơn DOOR_AUTH_TIMEOUT_MS (15000) của Door Node. */
#define ROBOT_SESSION_TIMEOUT_MS    12000U

/* Số lần kết nối lại tối đa khi lỗi xác thực. */
#define ROBOT_AUTH_MAX_RETRIES      3U

#define ROBOT_ACK_TIMEOUT_MS        2000U
#define ROBOT_ACK_RETRIES           2U
#define ROBOT_RESULT_TIMEOUT_MS     30000U

/* Kịch bản thử nghiệm: OPEN -> giữ -> CLOSE -> ngắt kết nối. */
#define ROBOT_DEMO_AUTO_COMMAND     1

/* Chờ sau khi xác thực xong rồi mới gửi OPEN, và giữ cửa lâu hơn Robot 1 (3000 ms),
 * để hai Robot cùng giữ cửa trong một khoảng thời gian. Chỉnh theo thực tế. */
#define ROBOT_DEMO_START_DELAY_MS   4000U
#define ROBOT_DEMO_HOLD_MS          12000U

#endif /* H_ROBOT_CONFIG_ */