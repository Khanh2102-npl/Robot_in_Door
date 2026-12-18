/*
 * Robot Kr client: xin khóa Kr (theo từng Door) từ API Server
 *
 *   - Kr = HMAC-SHA256(Kd, "robot" | robot_id LE16) do SERVER tính. Mỗi Door có
 *     Kd riêng nên Robot giữ một Kr riêng cho mỗi door_id (NVS key "kr_XXXX").
 *   - kr_client_fetch(door_id): Wi-Fi -> HTTPS POST -> nhận Kr + kd_version.
 *     Kết quả chỉ nằm trong RAM (dirty). Chỉ khi xác thực với Door THÀNH CÔNG mới
 *     gọi kr_client_commit(door_id) để ghi NVS, tránh lưu một Kr chưa chứng tỏ
 *     dùng được.
 *
 * Hợp đồng với server (cần bổ sung phía API Server):
 *   POST {ROBOT_SERVER_URL}/api/robots/door-key
 *   Header: Authorization: Bearer {ROBOT_API_TOKEN}
 *   Body:   {"robot_id": 1, "door_id": "DOOR_001"}
 *   200:    {"robot_id": 1, "door_id": "DOOR_001", "kd_version": 3, "kr": "<64 hex>"}
 *   401/403: token sai / Robot không có quyền với Door;  404: Door chưa có Kd.
 *
 * kr_client_fetch() chặn (Wi-Fi + TLS) và cần stack >= 8 KB: KHÔNG gọi từ
 * NimBLE host task hay app_main (ble_client chạy nó trong task riêng).
 * Kr không bao giờ được ghi log.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_KR_CLIENT_
#define H_KR_CLIENT_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KR_LEN              32U

#define KR_OK                0
#define KR_ERR_WIFI         (-1)   /* không vào được Wi-Fi */
#define KR_ERR_NET          (-2)   /* lỗi mạng / TLS / mã HTTP khác */
#define KR_ERR_DENIED       (-3)   /* server từ chối (401/403/404) */
#define KR_ERR_FORMAT       (-4)   /* phản hồi sai định dạng hoặc không khớp */
#define KR_ERR_STATE        (-5)   /* chưa init hoặc đang bận */

/* Gọi sau nvs_flash_init(). Trả 0 nếu OK. */
int  kr_client_init(void);

/* Lấy Kr của door_id (từ RAM hoặc NVS). Trả 0 nếu có, -1 nếu chưa có. */
int  kr_client_get_key(uint16_t door_id, uint8_t out[KR_LEN]);

/* kd_version của Kr đang giữ cho door_id; 0 nếu chưa có (dùng để log). */
uint32_t kr_client_version(uint16_t door_id);

/* Xin Kr mới cho door_id từ server. Trả KR_OK hoặc KR_ERR_*. Khi OK, Kr nằm
 * trong RAM (kr_client_get_key lấy được) nhưng CHƯA ghi NVS. */
int  kr_client_fetch(uint16_t door_id);

/* Ghi NVS Kr vừa xin cho door_id, nếu có Kr chưa ghi. Gọi khi xác thực thành
 * công. Không làm gì nếu không có gì cần ghi. */
void kr_client_commit(uint16_t door_id);

#ifdef __cplusplus
}
#endif

#endif /* H_KR_CLIENT_ */