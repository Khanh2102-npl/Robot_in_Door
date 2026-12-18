/*
 * Robot state (xem robot_state.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "robot_state.h"

#include <string.h>

#include "esp_log.h"
#include "freertos/semphr.h"
#include "nvs.h"

#define TAG             "ROBOT_STATE"
#define NVS_NAMESPACE   "robot_state"
#define NVS_KEY_CMDID   "cmd_id"

/* command_id được cấp theo khối: chỉ ghi NVS mỗi CMD_ID_BLOCK lệnh. Khi
 * khởi động lại, bộ đếm bắt đầu từ giá trị đã đặt trước nên không bao giờ
 * trùng command_id Door Node còn nhớ (Door Node bỏ qua lệnh trùng id). */
#define CMD_ID_BLOCK    32U

static SemaphoreHandle_t lock;
static EventGroupHandle_t events;
static robot_snapshot_t  st;

static uint32_t cmd_counter;
static uint32_t cmd_reserved;
static uint16_t seq_counter;

static void state_lock(void)   { xSemaphoreTake(lock, portMAX_DELAY); }
static void state_unlock(void) { xSemaphoreGive(lock); }

static void nvs_save_reserved(uint32_t value)
{
    nvs_handle_t handle;

    if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &handle) != ESP_OK) {
        ESP_LOGW(TAG, "Khong mo duoc NVS de luu command_id");
        return;
    }
    if (nvs_set_u32(handle, NVS_KEY_CMDID, value) != ESP_OK ||
        nvs_commit(handle) != ESP_OK) {
        ESP_LOGW(TAG, "Luu command_id vao NVS that bai");
    }
    nvs_close(handle);
}

static uint32_t nvs_load_reserved(void)
{
    nvs_handle_t handle;
    uint32_t value = 0U;

    if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &handle) == ESP_OK) {
        if (nvs_get_u32(handle, NVS_KEY_CMDID, &value) != ESP_OK) {
            value = 0U;
        }
        nvs_close(handle);
    }
    return value;
}

int robot_state_init(void)
{
    if (lock == NULL) {
        lock = xSemaphoreCreateMutex();
        events = xEventGroupCreate();
        if (lock == NULL || events == NULL) {
            return -1;
        }
    }

    memset(&st, 0, sizeof(st));
    st.link = ROBOT_LINK_IDLE;
    st.conn_handle = ROBOT_CONN_NONE;
    xEventGroupClearBits(events, 0xFFU);
    xEventGroupSetBits(events, ROBOT_EVT_DISCONNECTED);

    cmd_counter = nvs_load_reserved();
    cmd_reserved = cmd_counter + CMD_ID_BLOCK;
    nvs_save_reserved(cmd_reserved);
    seq_counter = 0U;
    return 0;
}

/* --------Liên kết-------- */
void robot_state_set_link(robot_link_state_t link)
{
    state_lock();
    st.link = link;
    state_unlock();
}

robot_link_state_t robot_state_get_link(void)
{
    robot_link_state_t link;

    state_lock();
    link = st.link;
    state_unlock();
    return link;
}

void robot_state_set_conn(uint16_t conn_handle)
{
    state_lock();
    st.conn_handle = conn_handle;
    state_unlock();
}

uint16_t robot_state_get_conn(void)
{
    uint16_t conn;

    state_lock();
    conn = st.conn_handle;
    state_unlock();
    return conn;
}

void robot_state_set_door_info(const door_info_t *info)
{
    if (info == NULL) {
        return;
    }
    state_lock();
    st.door_info = *info;
    st.door_info_valid = true;
    state_unlock();
}

void robot_state_set_door_status(const door_status_t *status)
{
    if (status == NULL) {
        return;
    }
    state_lock();
    st.door_status = *status;
    st.door_status_valid = true;
    state_unlock();
    ESP_LOGI(TAG, "Door status: state=%u fault=%u active_cmd=%lu",
             (unsigned)status->state, (unsigned)status->fault_code,
             (unsigned long)status->active_command_id);
}

void robot_state_set_ready(void)
{
    state_lock();
    st.link = ROBOT_LINK_READY;
    state_unlock();
    xEventGroupClearBits(events, ROBOT_EVT_DISCONNECTED);
    xEventGroupSetBits(events, ROBOT_EVT_READY);
}

void robot_state_reset_session(void)
{
    state_lock();
    st.link = ROBOT_LINK_IDLE;
    st.conn_handle = ROBOT_CONN_NONE;
    st.door_info_valid = false;
    st.door_status_valid = false;
    st.phase = ROBOT_CMD_NONE;
    state_unlock();
    xEventGroupClearBits(events, ROBOT_EVT_READY);
    xEventGroupSetBits(events, ROBOT_EVT_DISCONNECTED);
}

void robot_state_set_auth_giveup(void)
{
    state_lock();
    st.link = ROBOT_LINK_IDLE;
    state_unlock();
    xEventGroupSetBits(events, ROBOT_EVT_AUTH_GIVEUP);
}

void robot_state_clear_giveup(void)
{
    xEventGroupClearBits(events, ROBOT_EVT_AUTH_GIVEUP);
}

/* --------Lệnh-------- */
uint32_t robot_state_next_command_id(void)
{
    uint32_t id;

    state_lock();
    cmd_counter++;
    if (cmd_counter == 0U) {
        cmd_counter = 1U;
    }
    id = cmd_counter;
    if (cmd_counter >= cmd_reserved) {
        cmd_reserved = cmd_counter + CMD_ID_BLOCK;
        nvs_save_reserved(cmd_reserved);
    }
    state_unlock();
    return id;
}

uint16_t robot_state_next_sequence(void)
{
    uint16_t seq;

    state_lock();
    seq = ++seq_counter;
    state_unlock();
    return seq;
}

bool robot_state_begin_command(uint32_t command_id, door_action_t action)
{
    if (command_id == 0U) {
        return false;
    }
    state_lock();
    st.command_id = command_id;
    st.action = action;
    st.phase = ROBOT_CMD_WAIT_ACK;
    st.ack_accepted = false;
    st.ack_error = DOOR_ERR_NONE;
    st.result_success = false;
    st.result_error = DOOR_ERR_NONE;
    state_unlock();
    xEventGroupClearBits(events, ROBOT_EVT_CMD_ACK | ROBOT_EVT_CMD_RESULT);
    return true;
}

void robot_state_on_ack(const door_response_t *r)
{
    EventBits_t bits = ROBOT_EVT_CMD_ACK;

    if (r == NULL) {
        return;
    }
    state_lock();
    if (st.phase != ROBOT_CMD_WAIT_ACK || r->command_id != st.command_id) {
        state_unlock();
        ESP_LOGW(TAG, "Bo qua ACK khong khop: id=%lu", (unsigned long)r->command_id);
        return;
    }
    st.ack_accepted = (r->status == DOOR_ACK_ACCEPTED);
    st.ack_error = r->error_code;
    if (st.ack_accepted) {
        st.phase = ROBOT_CMD_WAIT_RESULT;
    } else {
        /* Bị từ chối: sẽ không có RESULT, kết thúc lệnh luôn. */
        st.phase = ROBOT_CMD_DONE;
        st.result_success = false;
        st.result_error = r->error_code;
        bits |= ROBOT_EVT_CMD_RESULT;
    }
    state_unlock();
    ESP_LOGI(TAG, "ACK id=%lu status=%u error=%u", (unsigned long)r->command_id,
             (unsigned)r->status, (unsigned)r->error_code);
    xEventGroupSetBits(events, bits);
}

void robot_state_on_result(const door_response_t *r)
{
    EventBits_t bits = ROBOT_EVT_CMD_RESULT;

    if (r == NULL) {
        return;
    }
    state_lock();
    if ((st.phase != ROBOT_CMD_WAIT_RESULT && st.phase != ROBOT_CMD_WAIT_ACK) ||
        r->command_id != st.command_id) {
        state_unlock();
        ESP_LOGW(TAG, "Bo qua RESULT khong khop: id=%lu", (unsigned long)r->command_id);
        return;
    }
    if (st.phase == ROBOT_CMD_WAIT_ACK) {
        /* RESULT đến trước ACK (mất ACK): coi như lệnh đã được nhận. */
        st.ack_accepted = true;
        bits |= ROBOT_EVT_CMD_ACK;
    }
    st.result_success = (r->status == DOOR_RESULT_SUCCESS);
    st.result_error = r->error_code;
    st.phase = ROBOT_CMD_DONE;
    state_unlock();
    ESP_LOGI(TAG, "RESULT id=%lu success=%u error=%u", (unsigned long)r->command_id,
             (unsigned)(r->status == DOOR_RESULT_SUCCESS), (unsigned)r->error_code);
    xEventGroupSetBits(events, bits);
}

/* --------Truy vấn / chờ-------- */
void robot_state_get_snapshot(robot_snapshot_t *out)
{
    if (out == NULL) {
        return;
    }
    state_lock();
    *out = st;
    state_unlock();
}

EventBits_t robot_state_wait(EventBits_t bits, TickType_t ticks)
{
    return xEventGroupWaitBits(events, bits, pdFALSE, pdFALSE, ticks);
}