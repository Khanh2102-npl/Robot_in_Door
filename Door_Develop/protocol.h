/*
 * Door Node <-> Robot binary protocol
 *
 * Module này chỉ định nghĩa DẠNG của dữ liệu (hằng số, enum, struct) và
 * cách mã hóa / giải mã packet. Không dùng NimBLE, FreeRTOS hay phần cứng,
 * nên có thể copy nguyên sang project Robot (GATT Client) và test trên PC.
 *
 * Mọi số nguyên nhiều byte đều là Little Endian.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_PROTOCOL_
#define H_PROTOCOL_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------- */
/* Hằng số giao thức                                                          */
/* -------------------------------------------------------------------------- */
#define DOOR_PROTOCOL_VERSION      0x01U
#define DOOR_NONCE_LEN             16U
#define DOOR_HMAC_LEN              32U

/* Độ dài từng loại packet (byte) */
#define DOOR_INFO_LEN              7U
#define AUTH_CHALLENGE_LEN         23U
#define AUTH_RESPONSE_LEN          39U
#define COMMAND_PACKET_LEN         14U
#define RESPONSE_PACKET_LEN        10U
#define DOOR_STATUS_LEN            9U
#define DOOR_AUTH_INPUT_LEN        (4U + DOOR_NONCE_LEN + 4U)

/* -------------------------------------------------------------------------- */
/* Enum                                                                       */
/* -------------------------------------------------------------------------- */
typedef enum {
    DOOR_MSG_AUTH_CHALLENGE = 0x01,
    DOOR_MSG_AUTH_RESPONSE  = 0x02, /* Door nhận phản hồi xác thực */
    DOOR_MSG_AUTH_RESULT    = 0x03,
    DOOR_MSG_COMMAND        = 0x04,
    DOOR_MSG_ACK            = 0x05,
    DOOR_MSG_STATUS         = 0x06,
    DOOR_MSG_RESULT         = 0x07,
    DOOR_MSG_ERROR          = 0x08
} door_message_type_t;

typedef enum {
    DOOR_ACTION_OPEN  = 0x01,
    DOOR_ACTION_CLOSE = 0x02
} door_action_t;

typedef enum {
    DOOR_STATE_CLOSED  = 0x00,
    DOOR_STATE_OPENING = 0x01,
    DOOR_STATE_OPEN    = 0x02,
    DOOR_STATE_CLOSING = 0x03,
    DOOR_STATE_FAULT   = 0x04
} door_state_t;

typedef enum {
    DOOR_ACCESS_PUBLIC  = 0x00,
    DOOR_ACCESS_PRIVATE = 0x01
} door_access_mode_t;

typedef enum {
    DOOR_ACK_ACCEPTED = 0x00,
    DOOR_ACK_REJECTED = 0x01
} door_ack_status_t;

typedef enum {
    DOOR_RESULT_SUCCESS = 0x00,
    DOOR_RESULT_FAILED  = 0x01
} door_result_t;

typedef enum {
    DOOR_ERR_NONE          = 0x00,
    DOOR_ERR_INVALID       = 0x01,
    DOOR_ERR_AUTH          = 0x02,
    DOOR_ERR_PERMISSION    = 0x03,
    DOOR_ERR_BUSY          = 0x04,
    DOOR_ERR_DUPLICATE     = 0x05,  /* Lỗi lệnh trùng lặp */
    DOOR_ERR_QUEUE_FULL    = 0x06,  /* Lỗi Queue đầy */
    DOOR_ERR_HARDWARE      = 0x07,  /* Lỗi phần cứng */
    DOOR_ERR_INTERNAL      = 0x08,  /* Lỗi nội bộ */
    DOOR_ERR_CANCELLED     = 0x09   /* Lệnh bị hủy: CLOSE cũ bị OPEN thay thế khi đảo chiều, hoặc CLOSE bị từ chối vì cửa đang OPENING */
} door_error_t;

#define DOOR_PERMISSION_OPEN   (1U << 0)
#define DOOR_PERMISSION_CLOSE  (1U << 1)

/* Lệnh đã giải mã, được chuyển từ callback BLE sang task điều khiển cửa. */
typedef struct {
    uint16_t robot_id;
    uint16_t door_id;
    uint16_t sequence;          /* Số thứ tự thông điệp */
    uint32_t command_id;        /* ID định danh lệnh */
    door_action_t action;
} door_command_t;

/* -------------------------------------------------------------------------- */
/* Đọc / ghi số nguyên Little Endian                                          */
/* -------------------------------------------------------------------------- */
uint16_t protocol_read_u16_le(const uint8_t *p);
uint32_t protocol_read_u32_le(const uint8_t *p);
void     protocol_write_u16_le(uint8_t *p, uint16_t value);
void     protocol_write_u32_le(uint8_t *p, uint32_t value);

/* -------------------------------------------------------------------------- */
/* Giải mã (byte -> dữ liệu)                                                  */
/* -------------------------------------------------------------------------- */

/* COMMAND (14 byte):
 *   [0] version  [1] type  [2..3] sequence  [4..5] robot_id  [6..7] door_id
 *   [8..11] command_id  [12] payload_len (=1)  [13] action
 *
 * Trả DOOR_ERR_NONE nếu packet đúng định dạng, DOOR_ERR_INVALID nếu sai.
 * Khi packet đủ độ dài, *out vẫn được điền (kể cả khi trả INVALID) để caller
 * còn biết command_id mà gửi ACK từ chối. Packet sai độ dài => out toàn 0.
 * Chỉ kiểm tra ĐỊNH DẠNG; việc door_id/action có hợp lệ hay không do
 * door_control quyết định. */
door_error_t protocol_parse_command(const uint8_t *buf, uint16_t len,
                                    door_command_t *out);

/* AUTH RESPONSE (39 byte):
 *   [0] version  [1..2] robot_id  [3..6] session_id  [7..38] HMAC-SHA256
 *
 * *hmac trỏ thẳng vào buf (không copy), chỉ dùng khi buf còn sống. */
door_error_t protocol_parse_auth_response(const uint8_t *buf, uint16_t len,
                                          uint16_t *robot_id,
                                          uint32_t *session_id,
                                          const uint8_t **hmac);

/* -------------------------------------------------------------------------- */
/* Đóng gói (dữ liệu -> byte)                                                 */
/* -------------------------------------------------------------------------- */

/* DOOR INFO (7 byte): version, door_id(2), access_mode, fw_major, fw_minor, 0 */
void protocol_build_info(uint8_t out[DOOR_INFO_LEN], uint16_t door_id,
                         uint8_t access_mode, uint8_t fw_major, uint8_t fw_minor);

/* AUTH CHALLENGE (23 byte): version, door_id(2), session_id(4), nonce(16) */
void protocol_build_challenge(uint8_t out[AUTH_CHALLENGE_LEN], uint16_t door_id,
                              uint32_t session_id,
                              const uint8_t nonce[DOOR_NONCE_LEN]);

/* Dữ liệu đưa vào HMAC (24 byte): robot_id(2), door_id(2), nonce(16), session_id(4).
 * Robot và Door Node phải dùng đúng hàm này để HMAC khớp nhau. */
void protocol_build_auth_input(uint8_t out[DOOR_AUTH_INPUT_LEN],
                               uint16_t robot_id, uint16_t door_id,
                               uint32_t session_id,
                               const uint8_t nonce[DOOR_NONCE_LEN]);

/* RESPONSE (10 byte): version, msg_type, sequence(2), command_id(4), status, error */
void protocol_build_response(uint8_t out[RESPONSE_PACKET_LEN], uint16_t sequence,
                             uint8_t msg_type, uint32_t command_id,
                             uint8_t status, uint8_t error_code);

/* DOOR STATUS (9 byte): version, door_id(2), state, fault, active_command_id(4) */
void protocol_build_status(uint8_t out[DOOR_STATUS_LEN], uint16_t door_id,
                           uint8_t state, uint8_t fault_code,
                           uint32_t active_command_id);

#ifdef __cplusplus
}
#endif

#endif /* H_PROTOCOL_ */