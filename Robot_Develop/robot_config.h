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

/* Door mặc định của kịch bản demo trong main.c. Door thực tế của mỗi nhiệm vụ
 * được truyền vào ble_client_connect_door(door_id). */
#ifndef TARGET_DOOR_ID
#define TARGET_DOOR_ID              0x0001U
#endif

#define ROBOT_DEVICE_NAME           "ROBOT-0001"

/*
 * CHỈ DÙNG KHÓA MẪU ĐỂ THỬ NGHIỆM: trùng với demo_door_key trong main.c của
 * Door Node. Chỉ được dùng khi ROBOT_USE_SERVER_KR = 0 (Door chưa có Kd). Khi
 * triển khai thật, khóa của từng Door là Kr lấy từ API Server. Khóa không bao
 * giờ được gửi qua BLE.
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
 * robot_task nhận ROBOT_EVT_AUTH_GIVEUP. Bộ đếm về 0 mỗi khi xác thực thành công
 * hoặc bắt đầu nhiệm vụ mới. Lần kết nối lại sau khi xin Kr mới KHÔNG tính vào
 * bộ đếm này. Lỗi không thuộc xác thực (kết nối thất bại, discover lỗi, sai
 * door_id...) vẫn quét lại như trước. */
#define ROBOT_AUTH_MAX_RETRIES      3U

/* Gửi lệnh: chờ ACK, gửi lại cùng command_id nếu không có ACK (Door Node
 * nhận biết lệnh trùng và không thực thi lặp). */
#define ROBOT_ACK_TIMEOUT_MS        2000U
#define ROBOT_ACK_RETRIES           2U
#define ROBOT_RESULT_TIMEOUT_MS     30000U

/* 1: chạy kịch bản thử nghiệm: với mỗi Door trong demo_doors (main.c) thực hiện
 *    kết nối -> OPEN -> chờ -> CLOSE -> ngắt kết nối (chạy một lần). */
#define ROBOT_DEMO_AUTO_COMMAND     1
#define ROBOT_DEMO_HOLD_MS          3000U

/* -------------------------------------------------------------------------- */
/* Xin Kr từ API Server                                                       */
/* -------------------------------------------------------------------------- */

/* 1: lấy Kr của từng Door từ server (Door phải đã có Kd). 0: dùng khóa mẫu
 * ROBOT_DOOR_KEY_INIT cho mọi Door (chế độ thử nghiệm). */
#define ROBOT_USE_SERVER_KR         1

/* ĐỔI cho đúng mạng của bạn. Không commit SSID/mật khẩu/token thật lên Git. */
#ifndef ROBOT_WIFI_SSID
#define ROBOT_WIFI_SSID             "YOUR_WIFI_SSID"
#endif
#ifndef ROBOT_WIFI_PASSWORD
#define ROBOT_WIFI_PASSWORD         "YOUR_WIFI_PASSWORD"
#endif
#define ROBOT_WIFI_MAX_RETRY        5U
#define ROBOT_WIFI_CONNECT_TIMEOUT_MS 15000U

/* Dùng https:// khi triển khai thật (Kr đi trong phản hồi). http:// chỉ để thử
 * trong mạng LAN kín. */
#ifndef ROBOT_SERVER_URL
#define ROBOT_SERVER_URL            "https://192.168.1.10:8000"
#endif

/* Token cấp cho Robot này khi đăng ký Robot trên server. */
#ifndef ROBOT_API_TOKEN
#define ROBOT_API_TOKEN             "PUT_ROBOT_API_TOKEN_HERE"
#endif

#define ROBOT_SERVER_TIMEOUT_MS     8000U
#define ROBOT_SERVER_RETRIES        2U

/* Thời gian tối đa cho cả bước kết nối Door của một nhiệm vụ (xin Kr + quét +
 * kết nối + xác thực). Quá hạn thì nhiệm vụ bị hủy. */
#define ROBOT_MISSION_CONNECT_TIMEOUT_MS 60000U

#endif /* H_ROBOT_CONFIG_ */