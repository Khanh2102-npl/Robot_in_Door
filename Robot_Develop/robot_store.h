/*
 * Robot provisioning store (NVS, namespace "rprov")
 *
 * Trả lời câu hỏi: "Robot này là ai và giữ bí mật định danh nào?"
 *   - robot_id, key_id và Ka (32 byte): nạp MỘT LẦN bởi Provisioning Station,
 *     chỉ xóa bằng ERASE. Ka dùng để ký request gửi API Server (không gửi qua BLE).
 *   - KCV (Key Check Value) để Station kiểm tra Ka đã lưu đúng mà không đọc Ka.
 *
 * Module này không dùng BLE. Bản ghi là một blob duy nhất nên ghi nguyên tử.
 * Khi bật NVS Encryption ở tầng partition, code này không phải đổi.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_ROBOT_STORE_
#define H_ROBOT_STORE_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RSTORE_KA_LEN      32U
#define RSTORE_KCV_LEN     4U

#define RSTORE_OK            0
#define RSTORE_ERR_STORAGE  (-1)
#define RSTORE_ERR_EXISTS   (-2)   /* đã có danh tính, từ chối ghi đè */
#define RSTORE_ERR_NONE     (-3)   /* chưa có danh tính */

/* Gọi sau nvs_flash_init(). Trả 0 nếu OK. */
int  robot_store_init(void);

bool robot_store_has_identity(void);

/* Ghi lần đầu. Trả RSTORE_ERR_EXISTS nếu đã có. */
int  robot_store_set_identity(uint16_t robot_id, uint32_t key_id,
                              const uint8_t ka[RSTORE_KA_LEN]);

/* Mọi con trỏ đầu ra đều có thể là NULL. */
int  robot_store_get_identity(uint16_t *robot_id, uint32_t *key_id,
                              uint8_t ka[RSTORE_KA_LEN]);

/* KCV = 4 byte đầu của HMAC-SHA256(Ka, "RKCV" | robot_id LE16).
 * Khác nhãn "KCV" của Door nên KCV của Door và Robot không bao giờ trùng nhau. */
int  robot_store_compute_kcv(uint8_t out[RSTORE_KCV_LEN]);

/* Xóa danh tính (nạp lại). Việc xác nhận vật lý do console đảm nhiệm. */
int  robot_store_erase(void);

#ifdef __cplusplus
}
#endif

#endif /* H_ROBOT_STORE_ */