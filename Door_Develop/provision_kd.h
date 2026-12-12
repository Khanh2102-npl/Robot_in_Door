/*
 * Door Node: nhận gói Kd đã mã hóa bằng Kp (AES-256-GCM)
 *
 * Định dạng gói (71 byte, số nguyên Little Endian):
 *   [0]      fmt = 0x01
 *   [1..2]   door_id
 *   [3..6]   version   (số thế hệ của Kd, phải LỚN HƠN bản đang lưu)
 *   [7..10]  key_id    (định danh Kp dùng để mã hóa, phải khớp key_id đã lưu)
 *   [11..22] nonce (12)
 *   [23..54] ciphertext (32) = Kd
 *   [55..70] tag (16)
 * AAD = 11 byte đầu (fmt | door_id | version | key_id).
 *
 * Hàm cài đặt này dùng chung cho UART (INJECT_KD) và Wi-Fi/Gateway sau này.
 * Kd không bao giờ được ghi log.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_PROVISION_KD_
#define H_PROVISION_KD_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KD_PKG_FMT      0x01U
#define KD_PKG_HDR_LEN  11U
#define KD_PKG_LEN      71U

typedef enum {
    KD_OK = 0,
    KD_ERR_LEN,        /* sai độ dài */
    KD_ERR_FMT,        /* sai byte định dạng */
    KD_ERR_NO_KP,      /* chưa có Kp */
    KD_ERR_DOOR,       /* door_id không khớp */
    KD_ERR_KEY_ID,     /* key_id không khớp Kp đang lưu */
    KD_ERR_AUTH,       /* GCM tag sai: sai Kp hoặc gói bị sửa */
    KD_ERR_REPLAY,     /* version <= bản đang lưu */
    KD_ERR_STORE       /* lỗi NVS */
} kd_result_t;

/* Kiểm tra, giải mã, chống replay, lưu NVS rồi nạp vào auth_server. */
kd_result_t provision_kd_install(const uint8_t *pkg, size_t len, uint32_t *version_out);

/* Gọi lúc khởi động (sau auth_init): nạp Kd đã lưu vào auth_server nếu có. */
void provision_kd_load(void);

#ifdef __cplusplus
}
#endif

#endif /* H_PROVISION_KD_ */