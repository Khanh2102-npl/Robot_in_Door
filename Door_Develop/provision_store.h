/*
 * Door Node provisioning store (NVS, namespace "prov")
 *
 * Trả lời câu hỏi: "Door đang giữ khóa nào, ở phiên bản nào?"
 *   - Kp (32 byte) cùng door_id và key_id: nạp MỘT LẦN, chỉ xóa bằng ERASE
 *   - Kd (32 byte) cùng version: khóa gốc của Door, thay đổi mỗi lần xoay khóa
 *   - KCV (Key Check Value) để Station kiểm tra Kp đã lưu đúng mà không đọc Kp
 *
 * Module này không dùng BLE. Mỗi bản ghi là một blob duy nhất nên ghi nguyên tử.
 * Khi bật NVS Encryption ở tầng partition, code này không phải đổi.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_PROVISION_STORE_
#define H_PROVISION_STORE_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PROV_KP_LEN    32U
#define PROV_KD_LEN    32U
#define PROV_KCV_LEN   4U

#define PROV_OK            0
#define PROV_ERR_STORAGE  (-1)
#define PROV_ERR_EXISTS   (-2)   /* đã có Kp, từ chối ghi đè */
#define PROV_ERR_NO_KP    (-3)

/* Gọi sau nvs_flash_init(). Trả 0 nếu OK. */
int  provision_store_init(void);

bool provision_store_has_kp(void);

/* Ghi Kp lần đầu. Trả PROV_ERR_EXISTS nếu đã có Kp. */
int  provision_store_set_kp(uint16_t door_id, uint32_t key_id, const uint8_t kp[PROV_KP_LEN]);
int  provision_store_get_kp(uint16_t *door_id, uint32_t *key_id, uint8_t kp[PROV_KP_LEN]);

/* KCV = 4 byte đầu của HMAC-SHA256(Kp, "KCV" | door_id LE16). */
int  provision_store_compute_kcv(uint8_t out[PROV_KCV_LEN]);

/* Kd: version phải do caller kiểm tra tăng dần trước khi gọi. */
int  provision_store_set_kd(uint32_t version, const uint8_t kd[PROV_KD_LEN]);
bool provision_store_get_kd(uint32_t *version, uint8_t kd[PROV_KD_LEN]);   /* true nếu có */
uint32_t provision_store_kd_version(void);                                  /* 0 nếu chưa có */

/* Xóa Kp và Kd (re-provision). Việc xác nhận vật lý do console đảm nhiệm. */
int  provision_store_erase(void);

#ifdef __cplusplus
}
#endif

#endif /* H_PROVISION_STORE_ */