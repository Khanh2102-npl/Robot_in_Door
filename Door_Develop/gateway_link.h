#ifndef H_GATEWAY_LINK_
#define H_GATEWAY_LINK_

#include <stdint.h>

#define GW_PHASE_ACK     1U
#define GW_PHASE_RESULT  2U

/* Ghi một sự kiện lệnh vào hàng đợi (RAM). Không chặn, gọi được từ callback BLE
 * và task cửa. action = 0: tự lấy từ ACK trước đó của cùng lệnh. */
void gateway_link_log(uint16_t robot_id, uint32_t command_id, uint8_t action,
                      uint8_t phase, uint8_t status, uint8_t error);

/* Door: nối AP của Gateway và giữ kết nối TCP trong task riêng, không chặn BLE.
 * Gọi sau nvs_flash_init(). Trả 0 nếu OK. */
int gateway_link_start(uint16_t door_id);

#endif /* H_GATEWAY_LINK_ */
