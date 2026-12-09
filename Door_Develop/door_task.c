/*
 * Door Node actuator task (xem door_task.h)
 *
 * Task này không nhận "lệnh" riêng lẻ. Nó được đánh thức khi door_control chấp
 * nhận một lệnh cần chuyển động (bắt đầu hoặc đảo chiều), rồi nhìn TRẠNG THÁI
 * cửa hiện tại (OPENING hay CLOSING) để biết phải đi hướng nào, và chạy cho tới
 * khi cửa đứng yên. Nếu trong lúc chạy có lệnh đảo chiều, nó được đánh thức lại
 * và đánh giá lại ngay, không cần chờ cửa tới đích cũ.
 *
 * Quy tắc ưu tiên (xem door_state.h): lệnh OPEN được ưu tiên ở mọi lúc. Đang
 * CLOSING mà nhận OPEN thì đảo chiều; đang OPENING mà nhận CLOSE thì lệnh CLOSE
 * bị hủy và cửa vẫn mở tiếp, nên task này không bao giờ phải đảo từ OPENING.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "door_task.h"

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "door_config.h"
#include "door_control.h"
#include "door_led.h"
#include "door_state.h"
#include "protocol.h"

#define TAG                         "DOOR_TASK"
#define DOOR_TASK_STACK             4096
#define DOOR_TASK_PRIORITY          5

/* Cửa đang cần chạy khi ở OPENING/CLOSING và có ít nhất một lệnh đang chờ. */
static bool needs_motion(const door_state_snapshot_t *snapshot)
{
    return (snapshot->state == DOOR_STATE_OPENING ||
            snapshot->state == DOOR_STATE_CLOSING) &&
           snapshot->pending_count > 0U;
}

#if DOOR_SIMULATE_HW

/*
 * GIẢ LẬP PHẦN CỨNG (DOOR_SIMULATE_HW = 1): không có cửa thật nào được điều khiển,
 * cửa được biểu diễn bằng 3 LED (xem door_led.h).
 *
 * Mỗi vòng lặp: hiển thị LED của hướng đang chạy rồi chờ DOOR_SIM_MOVE_TIME_MS.
 *   - Hết giờ không bị ngắt: cửa tới đích, báo qua door_control_arrived()
 *     (hoặc door_control_failed() nếu đang chèn lỗi).
 *   - Bị đánh thức giữa chừng (có lệnh đảo chiều): quay lại đầu vòng lặp, đọc
 *     trạng thái mới và chạy theo hướng mới. Mô phỏng chưa biết cửa đã đi được
 *     bao xa nên hướng mới luôn chạy đủ DOOR_SIM_MOVE_TIME_MS.
 */
static void drive_until_idle(void)
{
    static uint32_t motion_count;
    door_state_snapshot_t snapshot;

    for (;;) {
        door_state_get_snapshot(&snapshot);
        if (!needs_motion(&snapshot)) {
            return;
        }

        const door_state_t moving = snapshot.state;
        const bool opening = (moving == DOOR_STATE_OPENING);

        ESP_LOGW(TAG, "[SIM] %s (lenh moi nhat id=%lu, %u lenh cho): gia lap %u ms",
                 opening ? "OPENING" : "CLOSING",
                 (unsigned long)snapshot.active_command_id,
                 (unsigned int)snapshot.pending_count,
                 (unsigned int)DOOR_SIM_MOVE_TIME_MS);
        door_led_show(moving);

        if (door_control_wait(pdMS_TO_TICKS(DOOR_SIM_MOVE_TIME_MS))) {
            ESP_LOGW(TAG, "[SIM] Bi danh thuc giua chung, danh gia lai trang thai");
            continue;
        }

        motion_count++;
        if (((uint32_t)DOOR_SIM_FAIL_EVERY_N > 0U) &&
            ((motion_count % (uint32_t)DOOR_SIM_FAIL_EVERY_N) == 0U)) {
            ESP_LOGW(TAG, "[SIM] Chen loi gia lap o chuyen dong thu %lu",
                     (unsigned long)motion_count);
            door_led_show(DOOR_STATE_FAULT);
            door_control_failed(DOOR_ERR_HARDWARE);
            return;
        }

        if (door_control_arrived(moving)) {
            ESP_LOGW(TAG, "[SIM] Cua da toi dich: %s", opening ? "OPEN" : "CLOSED");
            door_led_show(opening ? DOOR_STATE_OPEN : DOOR_STATE_CLOSED);
        }
        /* Nếu arrived trả false thì hướng đã đổi: vòng lặp sau sẽ đánh giá lại. */
    }
}

#else /* DOOR_SIMULATE_HW == 0 */

static void drive_until_idle(void)
{
    door_state_snapshot_t snapshot;

    door_state_get_snapshot(&snapshot);
    if (!needs_motion(&snapshot)) {
        return;
    }

    /*
     * VỊ TRÍ TÍCH HỢP PHẦN CỨNG:
     * Tài liệu thiết kế hiện tại chưa xác định mạch điều khiển thủy lực,
     * các chân GPIO của công tắc hành trình hoặc chân nhận tín hiệu cảm biến.
     * Vì vậy, tác vụ mẫu này cố ý KHÔNG giả định rằng cửa đã mở hoặc đóng.
     * Thay khối lệnh này bằng trình tự điều khiển cơ cấu chấp hành thực tế
     * (snapshot.state cho biết hướng cần chạy: OPENING hoặc CLOSING):
     *   1. Kiểm tra các điều kiện liên động an toàn và trạng thái công tắc
     *      hành trình hiện tại.
     *   2. Điều khiển cơ cấu thủy lực theo hướng được yêu cầu. Khi đảo chiều
     *      cần dừng và chờ một khoảng an toàn trước khi chạy ngược lại.
     *   3. Dừng khi công tắc hành trình đích tác động, hết thời gian chờ
     *      hoặc phát hiện lỗi. Trong lúc chờ, dùng door_control_wait() để biết
     *      có lệnh đảo chiều hay không.
     *   4. Gọi door_control_arrived(snapshot.state) khi tới đích thật, hoặc
     *      door_control_failed(mã lỗi) khi thất bại.
     *
     * Cho đến khi bổ sung phần điều khiển phần cứng, hãy báo lỗi phần cứng
     * thay vì trả về SUCCESS không đúng sự thật cho Robot.
     */
    door_control_failed(DOOR_ERR_HARDWARE);
}

#endif /* DOOR_SIMULATE_HW */

static void door_task(void *arg)
{
    (void)arg;

    for (;;) {
        if (!door_control_wait(portMAX_DELAY)) {
            vTaskDelay(pdMS_TO_TICKS(100));   /* tránh quay vòng khi semaphore lỗi */
            continue;
        }
        drive_until_idle();
    }
}

int door_task_start(void)
{
#if DOOR_SIMULATE_HW
    ESP_LOGW(TAG, "*** CHE DO GIA LAP PHAN CUNG (DOOR_SIMULATE_HW=1): "
                  "KHONG co cua that nao duoc dieu khien ***");
    if (door_led_init() != 0) {
        /* Lỗi LED không nên chặn việc test luồng BLE: vẫn chạy, chỉ không có đèn. */
        ESP_LOGE(TAG, "[SIM] Khong khoi tao duoc LED, tiep tuc ma khong co den");
    } else {
        /* Cho LED khớp với trạng thái cửa mà door_state_init()/door_state_set() đã đặt. */
        door_state_snapshot_t snapshot;

        door_state_get_snapshot(&snapshot);
        door_led_show(snapshot.state);
    }
#endif

    if (xTaskCreate(door_task, "door_task", DOOR_TASK_STACK, NULL,
                    DOOR_TASK_PRIORITY, NULL) != pdPASS) {
        ESP_LOGE(TAG, "Cannot create door-control task");
        return -1;
    }
    return 0;
}