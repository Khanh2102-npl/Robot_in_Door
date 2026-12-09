/*
 * Door Node LED display (xem door_led.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "door_led.h"

#include <stdbool.h>
#include <stdint.h>

#include "driver/gpio.h"
#include "esp_err.h"
#include "esp_log.h"

#include "door_config.h"

#define TAG "DOOR_LED"

static bool initialized;

/* Mã 3 bit hiển thị trên LED3 LED2 LED1 cho từng trạng thái. */
static uint32_t led_code(door_state_t state)
{
    switch (state) {
    case DOOR_STATE_CLOSED:  return 0U;   /* 000 */
    case DOOR_STATE_OPENING: return 1U;   /* 001 */
    case DOOR_STATE_OPEN:    return 2U;   /* 010 */
    case DOOR_STATE_CLOSING: return 3U;   /* 011 */
    case DOOR_STATE_FAULT:
    default:                 return 7U;   /* 111 */
    }
}

static const char *state_name(door_state_t state)
{
    switch (state) {
    case DOOR_STATE_CLOSED:  return "CLOSED";
    case DOOR_STATE_OPENING: return "OPENING";
    case DOOR_STATE_OPEN:    return "OPEN";
    case DOOR_STATE_CLOSING: return "CLOSING";
    case DOOR_STATE_FAULT:   return "FAULT";
    default:                 return "INVALID(111)";
    }
}

static void set_led(int gpio, bool on)
{
    const uint32_t active = (DOOR_LED_ACTIVE_LEVEL != 0U) ? 1U : 0U;

    gpio_set_level((gpio_num_t)gpio, on ? active : (1U - active));
}

int door_led_init(void)
{
    const gpio_config_t config = {
        .pin_bit_mask = (1ULL << DOOR_LED1_GPIO) |
                        (1ULL << DOOR_LED2_GPIO) |
                        (1ULL << DOOR_LED3_GPIO),
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };

    initialized = false;

    if (gpio_config(&config) != ESP_OK) {
        ESP_LOGE(TAG, "Cannot configure LED GPIOs (%d, %d, %d)",
                 (int)DOOR_LED1_GPIO, (int)DOOR_LED2_GPIO, (int)DOOR_LED3_GPIO);
        return -1;
    }

    initialized = true;
    door_led_show(DOOR_STATE_CLOSED);
    ESP_LOGI(TAG, "LED ready: LED1=GPIO%d LED2=GPIO%d LED3=GPIO%d, active=%s",
             (int)DOOR_LED1_GPIO, (int)DOOR_LED2_GPIO, (int)DOOR_LED3_GPIO,
             (DOOR_LED_ACTIVE_LEVEL != 0U) ? "HIGH" : "LOW");
    return 0;
}

void door_led_show(door_state_t state)
{
    uint32_t code;

    if (!initialized) {
        return;
    }

    code = led_code(state);
    set_led(DOOR_LED1_GPIO, (code & 1U) != 0U);
    set_led(DOOR_LED2_GPIO, (code & 2U) != 0U);
    set_led(DOOR_LED3_GPIO, (code & 4U) != 0U);

    ESP_LOGI(TAG, "LED %s: LED3 LED2 LED1 = %u%u%u", state_name(state),
             (unsigned int)((code >> 2) & 1U), (unsigned int)((code >> 1) & 1U),
             (unsigned int)(code & 1U));
}