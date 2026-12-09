/*
 * Door Node state (xem door_state.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "door_state.h"

#include "freertos/FreeRTOS.h"

static portMUX_TYPE state_lock = portMUX_INITIALIZER_UNLOCKED;

static door_state_t current_state = DOOR_STATE_CLOSED;
static uint8_t current_fault_code;
static uint32_t pending_ids[DOOR_STATE_MAX_PENDING];
static uint8_t pending_count;

/* Các hàm *_locked chỉ gọi khi đã giữ state_lock. */
static void push_pending_locked(uint32_t command_id)
{
    if (pending_count < DOOR_STATE_MAX_PENDING) {
        pending_ids[pending_count++] = command_id;
    }
}

static void take_pending_locked(door_pending_list_t *out)
{
    if (out != NULL) {
        out->count = pending_count;
        for (uint8_t i = 0; i < pending_count; ++i) {
            out->ids[i] = pending_ids[i];
        }
    }
    pending_count = 0U;
}

void door_state_init(void)
{
    portENTER_CRITICAL(&state_lock);
    current_state = DOOR_STATE_CLOSED;
    current_fault_code = DOOR_ERR_NONE;
    pending_count = 0U;
    portEXIT_CRITICAL(&state_lock);
}

void door_state_get_snapshot(door_state_snapshot_t *out)
{
    if (out == NULL) {
        return;
    }

    portENTER_CRITICAL(&state_lock);
    out->state = current_state;
    out->fault_code = current_fault_code;
    out->pending_count = pending_count;
    out->active_command_id = (pending_count > 0U) ? pending_ids[pending_count - 1U] : 0U;
    portEXIT_CRITICAL(&state_lock);
}

void door_state_set(door_state_t state, uint8_t fault_code)
{
    portENTER_CRITICAL(&state_lock);
    current_state = state;
    current_fault_code = fault_code;
    portEXIT_CRITICAL(&state_lock);
}

door_admit_t door_state_admit(uint32_t command_id, door_action_t action,
                              door_pending_list_t *cancelled)
{
    const bool opening = (action == DOOR_ACTION_OPEN);
    const door_state_t target = opening ? DOOR_STATE_OPEN : DOOR_STATE_CLOSED;
    const door_state_t moving = opening ? DOOR_STATE_OPENING : DOOR_STATE_CLOSING;
    const door_state_t opposite_moving = opening ? DOOR_STATE_CLOSING : DOOR_STATE_OPENING;
    door_admit_t result;

    if (cancelled != NULL) {
        cancelled->count = 0U;
    }
    if (command_id == 0U) {
        return DOOR_ADMIT_INVALID;
    }

    portENTER_CRITICAL(&state_lock);
    if (current_state == DOOR_STATE_FAULT) {
        result = DOOR_ADMIT_FAULT;
    } else if (current_state == target) {
        result = DOOR_ADMIT_DONE;
    } else if (current_state == moving) {
        if (pending_count == 0U) {
            /* Cửa ở trạng thái đang chạy nhưng chưa có lệnh nào điều khiển
             * (ví dụ vừa khởi động ở OPENING): lệnh này phải đẩy cửa đi tiếp. */
            push_pending_locked(command_id);
            result = DOOR_ADMIT_START;
        } else if (pending_count >= DOOR_STATE_MAX_PENDING) {
            result = DOOR_ADMIT_FULL;
        } else {
            push_pending_locked(command_id);
            result = DOOR_ADMIT_JOIN;
        }
    } else if (!opening && current_state == DOOR_STATE_OPENING) {
        /* Lệnh OPEN được ưu tiên ở mọi lúc: CLOSE bị hủy, cửa tiếp tục mở. */
        result = DOOR_ADMIT_CANCELLED;
    } else {
        /* Đứng yên ở phía đối diện, hoặc đang CLOSING mà nhận OPEN (đảo chiều). */
        result = (current_state == opposite_moving) ? DOOR_ADMIT_REVERSE
                                                    : DOOR_ADMIT_START;
        take_pending_locked(cancelled);
        push_pending_locked(command_id);
        current_state = moving;
    }
    portEXIT_CRITICAL(&state_lock);

    return result;
}

bool door_state_arrive(door_state_t moving_state, door_pending_list_t *completed)
{
    bool arrived = false;

    if (completed != NULL) {
        completed->count = 0U;
    }

    portENTER_CRITICAL(&state_lock);
    if ((moving_state == DOOR_STATE_OPENING || moving_state == DOOR_STATE_CLOSING) &&
        current_state == moving_state) {
        current_state = (moving_state == DOOR_STATE_OPENING) ? DOOR_STATE_OPEN
                                                             : DOOR_STATE_CLOSED;
        current_fault_code = DOOR_ERR_NONE;
        take_pending_locked(completed);
        arrived = true;
    }
    portEXIT_CRITICAL(&state_lock);

    return arrived;
}

void door_state_fault(uint8_t fault_code, door_pending_list_t *failed)
{
    if (failed != NULL) {
        failed->count = 0U;
    }

    portENTER_CRITICAL(&state_lock);
    current_state = DOOR_STATE_FAULT;
    current_fault_code = fault_code;
    take_pending_locked(failed);
    portEXIT_CRITICAL(&state_lock);
}