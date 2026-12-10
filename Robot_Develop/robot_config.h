/*
 * Robot configuration
 *
 * Nơi duy nhất chứa các hằng số cấu hình riêng của Robot (tương ứng
 * door_config.h bên Door Node).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_ROBOT_CONFIG_
#define H_ROBOT_CONFIG_

/* ID của Robot này (phải có trong ACL của Door Node, khác 0). Nếu chạy nhiều
 * Robot cùng lúc, mỗi Robot PHẢI có ROBOT_ID và khóa riêng, và Door Node phải
 * có auth_add_robot() tương ứng trong main.c. */
#ifndef ROBOT_ID
#define ROBOT_ID                    0x0001U
#endif

/* Door Node đích. Sau khi đọc Door Information, nếu door_id khác giá trị này
 * thì Robot ngắt kết nối. */
#ifndef TARGET_DOOR_ID
#define TARGET_DOOR_ID              0x0001U
#endif

#define ROBOT_DEVICE_NAME           "ROBOT-0001"

/*
 * CHỈ DÙNG KHÓA MẪU ĐỂ THỬ NGHIỆM: trùng với demo_robot_01_key trong main.c
 * của Door Node. Khi triển khai thật phải thay bằng khóa ngẫu nhiên 32 byte
 * được cấp an toàn (nên nạp từ NVS đã mã hóa / flash encryption thay vì
 * biên dịch cứng vào firmware). Khóa không bao giờ được gửi qua BLE.
 */
#define ROBOT_DOOR_KEY_INIT {                                   \
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,             \
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,             \
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,             \
    0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F }

/* ATT MTU tối thiểu: Auth Response dài 39 byte, ghi cần MTU >= 39 + 3. */
#define ROBOT_MIN_ATT_MTU           42U

/* Thời gian tối đa từ lúc kết nối đến lúc xác thực xong (ms). Cố ý NHỎ HƠN
 * DOOR_AUTH_TIMEOUT_MS (15000) của Door Node để Robot tự phát hiện quá hạn
 * trước và tính đó là một lần lỗi xác thực. */
#define ROBOT_SESSION_TIMEOUT_MS    12000U

/* Số lần KẾT NỐI LẠI tối đa khi xác thực lỗi (bị Door từ chối, quá hạn lúc đang
 * xác thực, hoặc mất kết nối giữa chừng lúc xác thực). Tổng cộng Robot thử tối đa
 * 1 + ROBOT_AUTH_MAX_RETRIES lần; vượt quá thì dừng hẳn, không quét lại nữa và
 * robot_task nhận ROBOT_EVT_AUTH_GIVEUP. Bộ đếm về 0 mỗi khi xác thực thành công.
 * Lỗi không thuộc xác thực (kết nối thất bại, discover lỗi, sai door_id...) vẫn
 * quét lại như trước. */
#define ROBOT_AUTH_MAX_RETRIES      3U

/* Gửi lệnh: chờ ACK, gửi lại cùng command_id nếu không có ACK (Door Node
 * nhận biết lệnh trùng và không thực thi lặp). */
#define ROBOT_ACK_TIMEOUT_MS        2000U
#define ROBOT_ACK_RETRIES           2U
#define ROBOT_RESULT_TIMEOUT_MS     30000U

/* 1: sau khi xác thực xong tự chạy kịch bản thử nghiệm OPEN -> chờ -> CLOSE
 *    rồi ngắt kết nối (chạy một lần). */
#define ROBOT_DEMO_AUTO_COMMAND     1
#define ROBOT_DEMO_HOLD_MS          3000U

#endif /* H_ROBOT_CONFIG_ */
