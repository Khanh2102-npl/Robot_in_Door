/*
 * Robot button (xem robot_button.h)
 *
 * Quét mỗi 10 ms; mức mới phải giữ 3 lần liên tiếp (30 ms) mới được nhận.
 * Chỉ sinh sự kiện ở cạnh nhấn xuống, nên giữ nút không lặp lệnh.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "robot_button.h"

#include <stdbool.h>
#include <stdint.h>

#include "driver/gpio.h"
#include "esp_log.h"
#include "freertos/queue.h"
#include "freertos/task.h"

#define TAG              "ROBOT_BTN"
#define POLL_MS          10
#define DEBOUNCE_COUNT   3

typedef struct {
    gpio_num_t    gpio;
    door_action_t action;
    int           level;     /* mức ổn định hiện tại */
    int           count;     /* số lần liên tiếp đọc khác mức ổn định */
} button_t;

static button_t buttons[] = {
    { .gpio = (gpio_num_t)ROBOT_BTN_OPEN_GPIO,  .action = DOOR_ACTION_OPEN },
    { .gpio = (gpio_num_t)ROBOT_BTN_CLOSE_GPIO, .action = DOOR_ACTION_CLOSE },
};
#define BUTTON_COUNT  (sizeof(buttons) / sizeof(buttons[0]))

static QueueHandle_t queue;

static void button_task(void *arg)
{
    (void)arg;

    for (;;) {
        for (size_t i = 0; i < BUTTON_COUNT; ++i) {
            button_t *b = &buttons[i];
            int now = gpio_get_level(b->gpio);

            if (now == b->level) {
                b->count = 0;
                continue;
            }
            if (++b->count < DEBOUNCE_COUNT) {
                continue;
            }
            b->level = now;
            b->count = 0;
            if (now == 0) {
                ESP_LOGI(TAG, "Nhan nut %s",
                         b->action == DOOR_ACTION_OPEN ? "OPEN" : "CLOSE");
                (void)xQueueSend(queue, &b->action, 0);   /* đầy thì bỏ */
            }
        }
        vTaskDelay(pdMS_TO_TICKS(POLL_MS));
    }
}

int robot_button_init(void)
{
    const gpio_config_t config = {
        .pin_bit_mask = (1ULL << ROBOT_BTN_OPEN_GPIO) | (1ULL << ROBOT_BTN_CLOSE_GPIO),
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };

    if (gpio_config(&config) != ESP_OK) {
        ESP_LOGE(TAG, "Khong cau hinh duoc GPIO nut nhan");
        return -1;
    }
    /* Lấy mức hiện tại làm gốc: nút bị giữ lúc khởi động không tự sinh lệnh. */
    for (size_t i = 0; i < BUTTON_COUNT; ++i) {
        buttons[i].level = gpio_get_level(buttons[i].gpio);
    }

    queue = xQueueCreate(1, sizeof(door_action_t));
    if (queue == NULL ||
        xTaskCreate(button_task, "button_task", 3072, NULL, 5, NULL) != pdPASS) {
        ESP_LOGE(TAG, "Khong tao duoc queue/task nut nhan");
        return -1;
    }
    ESP_LOGI(TAG, "Nut OPEN=GPIO%d, CLOSE=GPIO%d", ROBOT_BTN_OPEN_GPIO, ROBOT_BTN_CLOSE_GPIO);
    return 0;
}

door_action_t robot_button_wait(TickType_t ticks)
{
    door_action_t action = DOOR_ACTION_NONE;

    if (queue == NULL || xQueueReceive(queue, &action, ticks) != pdTRUE) {
        return DOOR_ACTION_NONE;
    }
    return action;
}

void robot_button_flush(void)
{
    if (queue != NULL) {
        (void)xQueueReset(queue);
    }
}