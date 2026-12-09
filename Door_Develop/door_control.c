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

/* Cache lệnh gần nhất để không xử lý lặp khi Robot Retry cùng Command ID. */
static uint32_t last_command_id;
static bool last_command_valid;
static uint8_t last_ack_status;
static uint8_t last_error_code;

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

static void remember_result(uint32_t command_id, uint8_t status, uint8_t error_code)
{
    last_command_id = command_id;
    last_command_valid = true;
    last_ack_status = status;
    last_error_code = error_code;
}

static void notify_state_changed(void)
{
    if (listener.on_state_changed != NULL) {
        listener.on_state_changed();
    }
}

static void notify_done(uint32_t command_id, bool success, uint8_t error_code)
{
    if (listener.on_command_done != NULL) {
        listener.on_command_done(command_id, success, error_code);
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
    last_command_valid = false;
    last_command_id = 0U;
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
door_ack_t door_control_reject(uint32_t command_id, door_error_t error)
{
    remember_result(command_id, DOOR_ACK_REJECTED, (uint8_t)error);
    return make_ack(DOOR_ACK_REJECTED, (uint8_t)error, false, false);
}

door_ack_t door_control_submit(const door_command_t *command)
{
    door_pending_list_t cancelled;
    door_admit_t admit;

    if (command == NULL) {
        return make_ack(DOOR_ACK_REJECTED, DOOR_ERR_INTERNAL, false, false);
    }

    if (command->door_id != node_door_id ||
        (command->action != DOOR_ACTION_OPEN &&
         command->action != DOOR_ACTION_CLOSE) ||
        command->command_id == 0U) {
        return door_control_reject(command->command_id, DOOR_ERR_INVALID);
    }

    if (!auth_is_authenticated(command->robot_id)) {
        return door_control_reject(command->command_id, DOOR_ERR_AUTH);
    }

    if (last_command_valid && command->command_id == last_command_id) {
        /* Không xử lý lệnh trùng lần thứ hai: trả lại ACK đã lưu. */
        return make_ack(last_ack_status, last_error_code, false, false);
    }

    if (!auth_has_permission(command->robot_id, command->action)) {
        return door_control_reject(command->command_id, DOOR_ERR_PERMISSION);
    }

    /* So sánh với trạng thái cửa hiện tại và cập nhật trong một bước nguyên tử. */
    admit = door_state_admit(command->command_id, command->action, &cancelled);

    if (admit == DOOR_ADMIT_INVALID) {
        return door_control_reject(command->command_id, DOOR_ERR_INVALID);
    }
    if (admit == DOOR_ADMIT_FAULT) {
        return door_control_reject(command->command_id, DOOR_ERR_BUSY);
    }
    if (admit == DOOR_ADMIT_FULL) {
        return door_control_reject(command->command_id, DOOR_ERR_QUEUE_FULL);
    }
    if (admit == DOOR_ADMIT_CANCELLED) {
        ESP_LOGW(TAG, "Lenh CLOSE id=%lu bi huy: cua dang OPENING, uu tien lenh OPEN",
                 (unsigned long)command->command_id);
        return door_control_reject(command->command_id, DOOR_ERR_CANCELLED);
    }

    remember_result(command->command_id, DOOR_ACK_ACCEPTED, DOOR_ERR_NONE);

    if (admit == DOOR_ADMIT_DONE) {
        ESP_LOGI(TAG, "Cua da o dung vi tri, lenh id=%lu hoan tat ngay",
                 (unsigned long)command->command_id);
        return make_ack(DOOR_ACK_ACCEPTED, DOOR_ERR_NONE, false, true);
    }

    if (admit == DOOR_ADMIT_JOIN) {
        ESP_LOGI(TAG, "Cua dang chay dung huong, lenh id=%lu cho chung",
                 (unsigned long)command->command_id);
        return make_ack(DOOR_ACK_ACCEPTED, DOOR_ERR_NONE, true, false);
    }

    /* START hoặc REVERSE: các lệnh cũ (nếu có) bị hủy, task cửa được đánh thức. */
    for (uint8_t i = 0; i < cancelled.count; ++i) {
        ESP_LOGW(TAG, "Lenh id=%lu bi huy do dao chieu",
                 (unsigned long)cancelled.ids[i]);
        notify_done(cancelled.ids[i], false, DOOR_ERR_CANCELLED);
    }
    wake_worker();
    ESP_LOGI(TAG, "Nhan COMMAND id=%lu action=%u robot=0x%04X (%s)",
             (unsigned long)command->command_id,
             (unsigned)command->action, command->robot_id,
             admit == DOOR_ADMIT_REVERSE ? "dao chieu" : "bat dau");
    return make_ack(DOOR_ACK_ACCEPTED, DOOR_ERR_NONE, true, false);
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
        notify_done(completed.ids[i], true, DOOR_ERR_NONE);
    }
    return true;
}

void door_control_failed(uint8_t error_code)
{
    door_pending_list_t failed;

    door_state_fault(error_code, &failed);

    notify_state_changed();
    for (uint8_t i = 0; i < failed.count; ++i) {
        notify_done(failed.ids[i], false, error_code);
    }
}