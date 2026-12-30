/*
 * Robot button: hai nút nhấn OPEN / CLOSE
 *
 * Nối dây: GPIO ---[nút nhấn]--- GND (dùng pull-up nội, mức thấp = đang nhấn).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_ROBOT_BUTTON_
#define H_ROBOT_BUTTON_

#include "freertos/FreeRTOS.h"

#include "protocol.h"

#ifndef ROBOT_BTN_OPEN_GPIO
#define ROBOT_BTN_OPEN_GPIO     18
#endif
#ifndef ROBOT_BTN_CLOSE_GPIO
#define ROBOT_BTN_CLOSE_GPIO    19
#endif

/* Cấu hình GPIO và tạo task quét nút. Trả 0 nếu OK. */
int robot_button_init(void);

/* Chờ một lần nhấn. Trả DOOR_ACTION_OPEN, DOOR_ACTION_CLOSE,
 * hoặc DOOR_ACTION_NONE nếu hết thời gian chờ. */
door_action_t robot_button_wait(TickType_t ticks);

/* Bỏ các lần nhấn đang chờ (nhấn trong lúc Robot đang bận). */
void robot_button_flush(void);

#endif /* H_ROBOT_BUTTON_ */