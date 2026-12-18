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
    0x0e, 0x42, 0x57, 0xde, 0x6a, 0x00, 0x3f, 0xc9,             \
    0x5f, 0x19, 0xf7, 0x09, 0x6a, 0x3b, 0x9d, 0x5f,             \
    0xec, 0xd9, 0xb9, 0xea, 0x59, 0xe7, 0x1f, 0x28,             \
    0xb2, 0x82, 0x7c, 0x92, 0x77, 0x12, 0x53, 0x21 }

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
