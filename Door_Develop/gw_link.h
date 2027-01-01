/*
 * Khung tin Door <-> Gateway qua TCP. File này PHẢI giống nhau ở hai project.
 *   [0..1] độ dài payload (LE)  [2] loại  [3..] payload
 * TCP là luồng byte nên bên nhận phải ghép khung bằng gw_rx_push().
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_GW_LINK_
#define H_GW_LINK_

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define GW_TCP_PORT        5000
#define GW_PROTO_VER       1U
#define GW_HDR_LEN         3U
#define GW_MAX_PAYLOAD     256U
#define GW_EVENT_LEN       22U
#define GW_PING_MS         10000
#define GW_DEAD_MS         30000

enum {
    GW_MSG_HELLO     = 0x01,   /* Door->GW: ver(1) door_id(2) fw_major(1) fw_minor(1) */
    GW_MSG_HELLO_ACK = 0x02,   /* GW->Door: ver(1) */
    GW_MSG_PING      = 0x03,
    GW_MSG_PONG      = 0x04,
    /* Door->GW: boot_id(4) door_seq(4) robot_id(2) command_id(4) action(1)
     * phase(1: 1=ACK 2=RESULT) status(1) error(1) age_ms(4), Little Endian */
    GW_MSG_EVENT     = 0x05,
    GW_MSG_EVENT_ACK = 0x06    /* GW->Door: door_seq(4), gửi SAU khi đã ghi flash */
};

typedef struct {
    uint8_t buf[GW_HDR_LEN + GW_MAX_PAYLOAD];
    size_t  n;
} gw_rx_t;

/* Đóng khung vào out (>= GW_HDR_LEN + len). Trả tổng số byte, 0 nếu quá dài. */
static inline size_t gw_frame(uint8_t *out, uint8_t type, const uint8_t *pl, size_t len)
{
    if (len > GW_MAX_PAYLOAD) {
        return 0;
    }
    out[0] = (uint8_t)(len & 0xFFU);
    out[1] = (uint8_t)(len >> 8);
    out[2] = type;
    if (len > 0U) {
        memcpy(&out[GW_HDR_LEN], pl, len);
    }
    return GW_HDR_LEN + len;
}

/* Nạp 1 byte. Trả 1 khi đủ một khung (loại = buf[2], payload = &buf[3], dài *len),
 * 0 nếu chưa đủ, -1 nếu khung không hợp lệ (phải đóng kết nối). */
static inline int gw_rx_push(gw_rx_t *rx, uint8_t b, size_t *len)
{
    size_t need;

    rx->buf[rx->n++] = b;
    if (rx->n < GW_HDR_LEN) {
        return 0;
    }
    need = (size_t)rx->buf[0] | ((size_t)rx->buf[1] << 8);
    if (need > GW_MAX_PAYLOAD) {
        rx->n = 0;
        return -1;
    }
    if (rx->n < GW_HDR_LEN + need) {
        return 0;
    }
    *len = need;
    rx->n = 0;
    return 1;
}

#endif /* H_GW_LINK_ */
