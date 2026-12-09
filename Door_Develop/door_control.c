/*
 * Door Node command control (xem door_control.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "door_control.h"

#include <string.h>

#include "esp_log.h"
#include "freertos/semphr.h"

#include "auth_server.h"
#include "door_state.h"

#define TAG                 "DOOR_CTRL"

static SemaphoreHandle_t wake_sem;
static uint16_t node_door_id;
static door_control_listener_t listener;

/* Cache lệnh gần nhất CỦA TỪNG ROBOT để không xử lý lặp khi Robot Retry cùng
 * Command ID. Chỉ truy cập từ callback BLE (NimBLE host task) nên không cần khóa.
 * Hết chỗ thì ghi đè vòng tròn (best-effort). */
typedef struct {
    bool used;
    uint16_t robot_id;
    uint32_t command_id;
    uint8_t ack_status;
    uint8_t error_code;
} last_cmd_t;

static last_cmd_t last_cmds[DOOR_MAX_ROBOTS];
static uint8_t next_evict;

/* -------------------------------------------------------------------------- */
/* Helpers nội bộ                                                             */
/* -------------------------------------------------------------------------- */
static door_ack_t make_ack(uint8_t status, uint8_t error_code,
                           bool notify_status, bool done_immediately)
{
    door_ack_t ack = {
        .ack_status = status,
        .error_code = error_code,
        .notify_status = notify_status,
        .done_immediately = done_immediately,
    };
    return ack;
}

static last_cmd_t *find_last(uint16_t robot_id)
{
    for (int i = 0; i < (int)DOOR_MAX_ROBOTS; ++i) {
        if (last_cmds[i].used && last_cmds[i].robot_id == robot_id) {
            return &last_cmds[i];
        }
    }
    return NULL;
}

static void remember_result(uint16_t robot_id, uint32_t command_id,
                            uint8_t status, uint8_t error_code)
{
    last_cmd_t *entry;

    if (robot_id == 0U) {
        return;     /* chưa xác thực: không lưu */
    }
    entry = find_last(robot_id);
    if (entry == NULL) {
        for (int i = 0; i < (int)DOOR_MAX_ROBOTS; ++i) {
            if (!last_cmds[i].used) {
                entry = &last_cmds[i];
                break;
            }
        }
    }
    if (entry == NULL) {
        entry = &last_cmds[next_evict];
        next_evict = (uint8_t)((next_evict + 1U) % DOOR_MAX_ROBOTS);
    }
    entry->used = true;
    entry->robot_id = robot_id;
    entry->command_id = command_id;
    entry->ack_status = status;
    entry->error_code = error_code;
}

static void notify_state_changed(void)
{
    if (listener.on_state_changed != NULL) {
        listener.on_state_changed();
    }
}

static void notify_done(uint16_t robot_id, uint32_t command_id, bool success, uint8_t error_code)
{
    if (listener.on_command_done != NULL) {
        listener.on_command_done(robot_id, command_id, success, error_code);
    }
}

static void wake_worker(void)
{
    if (wake_sem != NULL) {
        xSemaphoreGive(wake_sem);
    }
}

/* -------------------------------------------------------------------------- */
/* Khởi tạo                                                                   */
/* -------------------------------------------------------------------------- */
int door_control_init(uint16_t door_id)
{
    if (wake_sem == NULL) {
        wake_sem = xSemaphoreCreateBinary();
        if (wake_sem == NULL) {
            ESP_LOGE(TAG, "Khong tao duoc semaphore danh thuc task cua");
            return -1;
        }
    } else {
        (void)xSemaphoreTake(wake_sem, 0);   /* bỏ tín hiệu cũ nếu có */
    }

    node_door_id = door_id;
    memset(last_cmds, 0, sizeof(last_cmds));
    next_evict = 0U;
    return 0;
}

void door_control_set_listener(const door_control_listener_t *new_listener)
{
    if (new_listener == NULL) {
        memset(&listener, 0, sizeof(listener));
    } else {
        listener = *new_listener;
    }
}

/* -------------------------------------------------------------------------- */
/* Phía BLE                                                                   */
/* -------------------------------------------------------------------------- */
door_ack_t door_control_reject(uint16_t conn_handle, uint32_t command_id, door_error_t error)
{
    /* robot_id lấy từ phiên của kết nối (0 nếu chưa xác thực -> không lưu cache). */
    remember_result(auth_get_robot_id(conn_handle), command_id,
                    DOOR_ACK_REJECTED, (uint8_t)error);
    return make_ack(DOOR_ACK_REJECTED, (uint8_t)error, false, false);
}

door_ack_t door_control_submit(uint16_t conn_handle, const door_command_t *command)
{
    door_pending_list_t cancelled;
    door_admit_t admit;
    const last_cmd_t *last;

    if (command == NULL) {
        return make_ack(DOOR_ACK_REJECTED, DOOR_ERR_INTERNAL, false, false);
    }

    if (command->door_id != node_door_id ||
        (command->action != DOOR_ACTION_OPEN &&
         command->action != DOOR_ACTION_CLOSE) ||
        command->command_id == 0U) {
        return door_control_reject(conn_handle, command->command_id, DOOR_ERR_INVALID);
    }

    if (!auth_is_authenticated(conn_handle, command->robot_id)) {
        return door_control_reject(conn_handle, command->command_id, DOOR_ERR_AUTH);
    }

    last = find_last(command->robot_id);
    if (last != NULL && command->command_id == last->command_id) {
        /* Không xử lý lệnh trùng lần thứ hai: trả lại ACK đã lưu. */
        return make_ack(last->ack_status, last->error_code, false, false);
    }

    if (!auth_has_permission(command->robot_id, command->action)) {
        return door_control_reject(conn_handle, command->command_id, DOOR_ERR_PERMISSION);
    }

    /* So sánh với trạng thái cửa hiện tại và cập nhật trong một bước nguyên tử. */
    admit = door_state_admit(command->robot_id, command->command_id,
                             command->action, &cancelled);

    if (admit == DOOR_ADMIT_INVALID) {
        return door_control_reject(conn_handle, command->command_id, DOOR_ERR_INVALID);
    }
    if (admit == DOOR_ADMIT_FAULT) {
        return door_control_reject(conn_handle, command->command_id, DOOR_ERR_BUSY);
    }
    if (admit == DOOR_ADMIT_FULL) {
        return door_control_reject(conn_handle, command->command_id, DOOR_ERR_QUEUE_FULL);
    }
    if (admit == DOOR_ADMIT_CANCELLED) {
        ESP_LOGW(TAG, "Lenh CLOSE robot=0x%04X id=%lu bi huy: cua dang OPENING, uu tien lenh OPEN",
                 command->robot_id, (unsigned long)command->command_id);
        return door_control_reject(conn_handle, command->command_id, DOOR_ERR_CANCELLED);
    }
    if (admit == DOOR_ADMIT_HELD) {
        ESP_LOGW(TAG, "Lenh CLOSE robot=0x%04X id=%lu bi tu choi: Robot khac dang giu cua mo",
                 command->robot_id, (unsigned long)command->command_id);
        return door_control_reject(conn_handle, command->command_id, DOOR_ERR_BUSY);
    }

    remember_result(command->robot_id, command->command_id, DOOR_ACK_ACCEPTED, DOOR_ERR_NONE);

    if (admit == DOOR_ADMIT_RELEASED) {
        ESP_LOGI(TAG, "Robot 0x%04X nha cua (id=%lu), con %u Robot khac giu nen cua van mo",
                 command->robot_id, (unsigned long)command->command_id,
                 (unsigned)door_state_holder_count());
        return make_ack(DOOR_ACK_ACCEPTED, DOOR_ERR_NONE, false, true);
    }

    if (admit == DOOR_ADMIT_DONE) {
        ESP_LOGI(TAG, "Cua da o dung vi tri, lenh robot=0x%04X id=%lu hoan tat ngay",
                 command->robot_id, (unsigned long)command->command_id);
        return make_ack(DOOR_ACK_ACCEPTED, DOOR_ERR_NONE, false, true);
    }

    if (admit == DOOR_ADMIT_JOIN) {
        ESP_LOGI(TAG, "Cua dang chay dung huong, lenh robot=0x%04X id=%lu cho chung",
                 command->robot_id, (unsigned long)command->command_id);
        return make_ack(DOOR_ACK_ACCEPTED, DOOR_ERR_NONE, true, false);
    }

    /* START hoặc REVERSE: các lệnh cũ (nếu có, có thể của Robot khác) bị hủy,
     * task cửa được đánh thức. */
    for (uint8_t i = 0; i < cancelled.count; ++i) {
        ESP_LOGW(TAG, "Lenh robot=0x%04X id=%lu bi huy do dao chieu",
                 cancelled.items[i].robot_id, (unsigned long)cancelled.items[i].command_id);
        notify_done(cancelled.items[i].robot_id, cancelled.items[i].command_id,
                    false, DOOR_ERR_CANCELLED);
    }
    wake_worker();
    ESP_LOGI(TAG, "Nhan COMMAND id=%lu action=%u robot=0x%04X (%s)",
             (unsigned long)command->command_id,
             (unsigned)command->action, command->robot_id,
             admit == DOOR_ADMIT_REVERSE ? "dao chieu" : "bat dau");
    return make_ack(DOOR_ACK_ACCEPTED, DOOR_ERR_NONE, true, false);
}

void door_control_release_robot(uint16_t robot_id)
{
    if (robot_id != 0U && door_state_release(robot_id)) {
        ESP_LOGI(TAG, "Robot 0x%04X ngat ket noi, thoi giu cua (con %u holder)",
                 robot_id, (unsigned)door_state_holder_count());
    }
}

/* -------------------------------------------------------------------------- */
/* Phía task điều khiển cửa                                                   */
/* -------------------------------------------------------------------------- */
bool door_control_wait(TickType_t wait_ticks)
{
    if (wake_sem == NULL) {
        return false;
    }
    return xSemaphoreTake(wake_sem, wait_ticks) == pdTRUE;
}

bool door_control_arrived(door_state_t moving_state)
{
    door_pending_list_t completed;

    if (!door_state_arrive(moving_state, &completed)) {
        return false;
    }

    /* Báo trạng thái thực tế (OPEN/CLOSED) trước, rồi RESULT cho từng lệnh. */
    notify_state_changed();
    for (uint8_t i = 0; i < completed.count; ++i) {
        notify_done(completed.items[i].robot_id, completed.items[i].command_id,
                    true, DOOR_ERR_NONE);
    }
    return true;
}

void door_control_failed(uint8_t error_code)
{
    door_pending_list_t failed;

    door_state_fault(error_code, &failed);

    notify_state_changed();
    for (uint8_t i = 0; i < failed.count; ++i) {
        notify_done(failed.items[i].robot_id, failed.items[i].command_id,
                    false, error_code);
    }
}
