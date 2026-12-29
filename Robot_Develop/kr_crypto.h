/*
 * Robot Kr crypto: phần mật mã THUẦN của việc xin Kr từ API Server
 *
 * Không dùng ESP-IDF (chỉ mbedTLS) nên kiểm tra được trên PC, đối chiếu từng byte với
 * app/crypto.py của server. Hợp đồng chi tiết: API_Sever/docs/robot_api.md.
 *
 *   sign_key  = HMAC-SHA256(Ka, "api-sign-v1")
 *   chuỗi ký  = "v1" \n METHOD \n path \n timestamp \n nonce \n hex(SHA-256(body))
 *   signature = hex thường của HMAC-SHA256(sign_key, chuỗi ký)
 *   wrap_key  = HMAC-SHA256(Ka, "kr-wrap-v1")
 *   gói Kr (69 byte) = fmt(1)=1 | robot_id(2) | door_id(2) | kd_version(4)   <- AAD 9 byte
 *                      | nonce(12) | ciphertext(32) = Kr | tag(16)       (AES-256-GCM)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_KR_CRYPTO_
#define H_KR_CRYPTO_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KR_KEY_LEN        32U
#define KR_PKG_LEN        69U
#define KR_SIG_HEX_LEN    64U

#define KR_CRYPTO_OK            0
#define KR_CRYPTO_ERR_FORMAT   (-1)   /* tham số / độ dài / định dạng sai */
#define KR_CRYPTO_ERR_TAG      (-2)   /* GCM tag sai: sai Ka hoặc gói bị sửa */
#define KR_CRYPTO_ERR_IDS      (-3)   /* robot_id / door_id trong gói không phải của mình */

/* out_hex dài tối thiểu KR_SIG_HEX_LEN + 1 byte (có ký tự kết thúc). body có thể là
 * NULL khi body_len = 0. method viết hoa, ví dụ "POST". */
int kr_make_signature(const uint8_t ka[KR_KEY_LEN], const char *method, const char *path,
                      const char *timestamp, const char *nonce,
                      const uint8_t *body, size_t body_len,
                      char out_hex[KR_SIG_HEX_LEN + 1U]);

/* Mở gói Kr 69 byte. Chỉ trả OK khi tag đúng VÀ robot_id/door_id trong gói đúng là
 * robot_num/door_num mong đợi. Khi OK: *kd_version (>= 1) và kr được điền. */
int kr_unwrap_package(const uint8_t ka[KR_KEY_LEN], const uint8_t *pkg, size_t len,
                      uint16_t robot_num, uint16_t door_num,
                      uint32_t *kd_version, uint8_t kr[KR_KEY_LEN]);

/* Giải base64 chuẩn (có đệm '='). Trả 0 nếu OK, -1 nếu sai hoặc không đủ chỗ. */
int kr_base64_decode(const char *in, uint8_t *out, size_t out_max, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* H_KR_CRYPTO_ */