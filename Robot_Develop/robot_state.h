/*
 * Robot state
 *
 * Trả lời câu hỏi: "Robot đang ở bước nào và lệnh đang chạy ra sao?"
 *   - Trạng thái liên kết với Door Node (scan -> ... -> READY)
 *   - Thông tin Door Node (Door Info, Door Status mới nhất)
 *   - Lệnh đang thực hiện (command_id, ACK, RESULT)
 *   - Cấp command_id / sequence (command_id không lặp lại sau khi khởi động lại)
 *   - Event group để task ứng dụng chờ mà không phải chạy trong callback BLE
 *
 * Module này KHÔNG dùng NimBLE. Có thể gọi từ NimBLE host task và task ứng dụng.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_ROBOT_STATE_
#define H_ROBOT_STATE_

#include <stdbool.h>
#include <stdint.h>

#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"

#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ROBOT_CONN_NONE   0xFFFFU      /* = BLE_HS_CONN_HANDLE_NONE */

typedef enum {
    ROBOT_LINK_IDLE = 0,
    ROBOT_LINK_SCANNING,
    ROBOT_LINK_CONNECTING,
    ROBOT_LINK_DISCOVERING,
    ROBOT_LINK_READING_INFO,
    ROBOT_LINK_SUBSCRIBING,
    ROBOT_LINK_AUTHENTICATING,
    ROBOT_LINK_READY                   /* đã xác thực, được phép gửi lệnh */
} robot_link_state_t;

typedef enum {
    ROBOT_CMD_NONE = 0,
    ROBOT_CMD_WAIT_ACK,
    ROBOT_CMD_WAIT_RESULT,
    ROBOT_CMD_DONE
} robot_cmd_phase_t;

/* Bit của event group */
#define ROBOT_EVT_READY         (1U << 0)   /* xác thực xong, sẵn sàng gửi lệnh */
#define ROBOT_EVT_DISCONNECTED  (1U << 1)   /* không có kết nối */
#define ROBOT_EVT_CMD_ACK       (1U << 2)   /* đã nhận ACK của lệnh hiện tại */
#define ROBOT_EVT_CMD_RESULT    (1U << 3)   /* lệnh hiện tại đã có kết quả cuối */
#define ROBOT_EVT_AUTH_GIVEUP   (1U << 4)   /* không xin được Kr hoặc xác thực lỗi quá giới hạn, Robot đã dừng kết nối lại */

typedef struct {
    robot_link_state_t link;
    uint16_t           conn_handle;
    bool               door_info_valid;
    door_info_t        door_info;
    bool               door_status_valid;
    door_status_t      door_status;

    robot_cmd_phase_t  phase;
    uint32_t           command_id;
    door_action_t      action;
    bool               ack_accepted;
    uint8_t            ack_error;
    bool               result_success;
    uint8_t            result_error;
} robot_snapshot_t;

/* Gọi sau nvs_flash_init(). Trả 0 nếu OK. */
int  robot_state_init(void);

/* --------Liên kết-------- */
void               robot_state_set_link(robot_link_state_t link);
robot_link_state_t robot_state_get_link(void);
void               robot_state_set_conn(uint16_t conn_handle);
uint16_t           robot_state_get_conn(void);
void               robot_state_set_door_info(const door_info_t *info);
void               robot_state_set_door_status(const door_status_t *status);
void               robot_state_set_ready(void);        /* link = READY, bật EVT_READY */
void               robot_state_reset_session(void);    /* khi mất kết nối: xóa phiên, bật EVT_DISCONNECTED */
void               robot_state_set_auth_giveup(void);  /* link = IDLE, bật EVT_AUTH_GIVEUP */
void               robot_state_clear_giveup(void);     /* xóa EVT_AUTH_GIVEUP khi bắt đầu nhiệm vụ mới */

/* --------Lệnh-------- */
uint32_t robot_state_next_command_id(void);            /* luôn khác 0, không lặp sau reboot */
uint16_t robot_state_next_sequence(void);
bool     robot_state_begin_command(uint32_t command_id, door_action_t action);
void     robot_state_on_ack(const door_response_t *response);
void     robot_state_on_result(const door_response_t *response);

/* --------Truy vấn / chờ-------- */
void        robot_state_get_snapshot(robot_snapshot_t *out);
EventBits_t robot_state_wait(EventBits_t bits, TickType_t ticks);   /* chờ BẤT KỲ bit nào, không xóa bit */

#ifdef __cplusplus
}
#endif

#endif /* H_ROBOT_STATE_ */