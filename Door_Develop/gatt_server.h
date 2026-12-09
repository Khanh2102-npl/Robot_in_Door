/*
 * Door Node GATT server
 * ESP-IDF v5.5.5 / NimBLE / ESP32-C6
 *
 * Trả lời câu hỏi: "Dữ liệu đi qua BLE bằng đường nào?"
 *   - UUID, bảng service/characteristic của Door Service
 *   - Callback đọc/ghi characteristic, gửi notify (Response, Door Status)
 *   - Nối các characteristic với auth_server và door_control
 *
 * Callback BLE chỉ kiểm tra và đưa lệnh vào hàng đợi; việc điều khiển cửa do
 * door_task thực hiện.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_GATT_SERVER_
#define H_GATT_SERVER_

#include <stdint.h>

#include "host/ble_uuid.h"

#ifdef __cplusplus
extern "C" {
#endif

struct ble_gatt_register_ctxt;

void gatt_svr_register_cb(struct ble_gatt_register_ctxt *ctxt, void *arg);
int  gatt_svr_init(void);

/* UUID 128-bit của Door Service; ble_server dùng khi quảng bá, để UUID chỉ
 * được định nghĩa một chỗ duy nhất trong gatt_server.c. */
const ble_uuid128_t *gatt_svr_get_service_uuid(void);

/* Gọi từ GAP event callback (ble_server) khi connect/disconnect. */
void gatt_svr_on_connect(uint16_t conn_handle);
void gatt_svr_on_disconnect(uint16_t conn_handle);

#ifdef __cplusplus
}
#endif

#endif /* H_GATT_SERVER_ */