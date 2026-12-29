/*
 * Robot Kr client: xin khóa Kr (theo từng Door) từ API Server
 *
 *   - Kr = HMAC-SHA256(Kd, "robot" | robot_id LE16) do SERVER tính. Mỗi Door có
 *     Kd riêng nên Robot giữ một Kr riêng cho mỗi door_id (NVS key "kr_XXXX").
 *   - kr_client_fetch(door_id): WiFi -> SNTP (nếu chưa có giờ) -> HTTP(S) POST ký bằng
 *     Ka -> nhận gói Kr bọc AES-GCM bằng Ka + kd_version -> mở gói.
 *     Kết quả chỉ nằm trong RAM (dirty). Chỉ khi xác thực với Door THÀNH CÔNG mới
 *     gọi kr_client_commit(door_id) để ghi NVS, tránh lưu một Kr chưa chứng tỏ
 *     dùng được.
 *
 * Hợp đồng với server (API_Sever/docs/robot_api.md):
 *   POST {ROBOT_SERVER_URL}/api/robots/ROBOT_001/doors/DOOR_001/key   (không có thân)
 *   Header: X-Timestamp, X-Nonce (16 byte ngẫu nhiên, hex), X-Signature
 *           = HMAC(HMAC(Ka,"api-sign-v1"), "v1\nPOST\n<path>\n<ts>\n<nonce>\n<sha256(body)>")
 *   200: {"robot_id","door_id","kd_version","wrapped_kr":"<base64 gói 69 byte>"}
 *   401: chữ ký / giờ lệch quá 60 giây / nonce lặp / Robot bị thu hồi
 *   403: Robot chưa được cấp quyền với Door này
 *   409: Door chưa có Kd được xác nhận (chưa chạy install-kd)
 *
 * robot_id và Ka lấy từ robot_store (do Provisioning Station nạp), không biên dịch cứng.
 *
 * kr_client_fetch() chặn (WiFi + HTTP) và cần stack >= 8 KB: KHÔNG gọi từ
 * NimBLE host task hay app_main (ble_client chạy nó trong task riêng).
 * Kr và Ka không bao giờ được ghi log.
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
#define KR_ERR_NET          (-2)   /* lỗi mạng / TLS / mã HTTP 5xx: CÓ THỂ thử lại */
#define KR_ERR_DENIED       (-3)   /* 403: Robot chưa được cấp quyền với Door này */
#define KR_ERR_FORMAT       (-4)   /* phản hồi sai định dạng / không mở được gói Kr */
#define KR_ERR_STATE        (-5)   /* chưa init hoặc đang bận */
#define KR_ERR_UNAUTH       (-6)   /* 401: chữ ký sai, giờ lệch, hoặc Robot bị thu hồi */
#define KR_ERR_NO_KD        (-7)   /* 409: Door chưa có Kd được xác nhận trên server */
#define KR_ERR_TIME         (-8)   /* không đồng bộ được giờ (SNTP) */
#define KR_ERR_NOID         (-9)   /* Robot chưa được nạp danh tính (provision-robot) */

/* Gọi sau nvs_flash_init(). Trả 0 nếu OK. */
int  kr_client_init(void);

/* Lấy Kr của door_id (từ RAM hoặc NVS). Trả 0 nếu có, -1 nếu chưa có. */
int  kr_client_get_key(uint16_t door_id, uint8_t out[KR_LEN]);

/* kd_version của Kr đang giữ cho door_id; 0 nếu chưa có (dùng để log). */
uint32_t kr_client_version(uint16_t door_id);

/* Xin Kr mới cho door_id từ server. Trả KR_OK hoặc KR_ERR_*. Khi OK, Kr nằm
 * trong RAM (kr_client_get_key lấy được) nhưng CHƯA ghi NVS. Chỉ KR_ERR_NET được
 * thử lại bên trong (mỗi lần với timestamp và nonce mới). */
int  kr_client_fetch(uint16_t door_id);

/* Ghi NVS Kr vừa xin cho door_id, nếu có Kr chưa ghi. Gọi khi xác thực thành
 * công. Không làm gì nếu không có gì cần ghi. */
void kr_client_commit(uint16_t door_id);

#ifdef __cplusplus
}
#endif

#endif /* H_KR_CLIENT_ */