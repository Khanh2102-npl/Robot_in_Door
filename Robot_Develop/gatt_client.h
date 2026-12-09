/*
 * Robot GATT client
 *
 * Trả lời câu hỏi: "Robot truy cập Door Service trên Door Node bằng đường nào?"
 *   - UUID của Door Service và 6 characteristic (khớp gatt_server.c của Door Node)
 *   - Trao đổi MTU, khám phá service/characteristic/descriptor
 *   - Đọc Door Info / Auth Challenge / Door Status, ghi Auth Response / Command
 *   - Đăng ký nhận notify (Response, Door Status) và giải mã thành struct
 *
 * Module này không biết gì về luồng xác thực hay trạng thái Robot: kết quả
 * trả về qua callback (do ble_client nối vào). Mỗi lúc chỉ có một thao tác
 * discover/subscribe chạy trên một kết nối.
 *
 * Mọi callback chạy trong NimBLE host task, KHÔNG được chặn (block).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_GATT_CLIENT_
#define H_GATT_CLIENT_

#include <stdint.h>

#include "host/ble_hs.h"
#include "host/ble_uuid.h"

#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* status = 0 nếu thành công; ngược lại là mã lỗi NimBLE (BLE_HS_*). Khi Door
 * Node từ chối bằng ATT error, status = BLE_HS_ERR_ATT_BASE (0x100) + mã ATT. */
typedef void (*gatt_client_done_cb_t)(uint16_t conn_handle, int status, void *arg);
typedef void (*gatt_client_read_cb_t)(uint16_t conn_handle, int status,
                                      const uint8_t *data, uint16_t len, void *arg);

/* Listener nhận dữ liệu Door Node gửi lên bằng notify. */
typedef struct {
    void (*on_response)(uint16_t conn_handle, const door_response_t *response);
    void (*on_status)(uint16_t conn_handle, const door_status_t *status);
} gatt_client_listener_t;

/* Khởi tạo bảng theo dõi peer (peer_init). Gọi một lần trước khi chạy host. */
int  gatt_client_init(void);
void gatt_client_set_listener(const gatt_client_listener_t *listener);

/* UUID Door Service, ble_client dùng để lọc gói quảng bá. */
const ble_uuid128_t *gatt_client_service_uuid(void);

/* --------Vòng đời kết nối-------- */
/* peer_add + trao đổi MTU (cần >= ROBOT_MIN_ATT_MTU) + khám phá GATT và kiểm
 * tra đủ 6 characteristic. cb được gọi khi xong. */
int  gatt_client_start(uint16_t conn_handle, gatt_client_done_cb_t cb, void *arg);
void gatt_client_on_disconnect(uint16_t conn_handle);

/* --------Đọc-------- */
int gatt_client_read_info(uint16_t conn_handle, gatt_client_read_cb_t cb, void *arg);
int gatt_client_read_challenge(uint16_t conn_handle, gatt_client_read_cb_t cb, void *arg);
int gatt_client_read_status(uint16_t conn_handle, gatt_client_read_cb_t cb, void *arg);

/* --------Ghi-------- */
int gatt_client_write_auth_response(uint16_t conn_handle, const uint8_t *data, uint16_t len,
                                    gatt_client_done_cb_t cb, void *arg);
int gatt_client_write_command(uint16_t conn_handle, const uint8_t *data, uint16_t len,
                              gatt_client_done_cb_t cb, void *arg);

/* --------Notify-------- */
/* Bật notify cho Response rồi Door Status (ghi CCCD). */
int  gatt_client_subscribe(uint16_t conn_handle, gatt_client_done_cb_t cb, void *arg);
/* Gọi từ GAP event BLE_GAP_EVENT_NOTIFY_RX. */
void gatt_client_on_notify(uint16_t conn_handle, uint16_t attr_handle, struct os_mbuf *om);

#ifdef __cplusplus
}
#endif

#endif /* H_GATT_CLIENT_ */
