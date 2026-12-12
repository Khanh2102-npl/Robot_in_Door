/*
 * Door Node provisioning console (UART0 / cổng CH343)
 *
 * Giao thức dòng văn bản, mỗi dòng kết thúc '\n'. Dòng log ESP_LOG không có
 * tiền tố "@PROV " nên Station bỏ qua.
 *
 *   Station -> Door:  @PROV <CMD> <HEX|-> *<CRC16>
 *   Door -> Station:  @PROV <OK|ERR> <CMD> <HEX|-> *<CRC16>
 *
 * CRC16 = CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF) tính trên phần nằm giữa
 * "@PROV " và " *", tức "CMD HEX" cho lệnh và "OK CMD HEX" cho phản hồi.
 * HEX là chữ hoa, "-" nghĩa là rỗng. CRC viết 4 chữ số hex hoa.
 *
 * Lệnh và payload (số nguyên Little Endian):
 *   HELLO      -                          -> ver(1) chip(1) fw_major(1) fw_minor(1)
 *                                            state(1: 0=UNPROV 1=PROV) mac(6) door_id(2)
 *   SET_KP     door_id(2) key_id(4) Kp(32) -> KCV(4)     (chỉ khi chưa có Kp)
 *   STATUS     -                          -> state(1) door_id(2) key_id(4)
 *                                            kd_present(1) kd_version(4) KCV(4)
 *   ERASE      -                          -> -           (cần giữ nút BOOT)
 *   INJECT_KD  gói Kd 71 byte             -> version(4)  (chỉ để test)
 *
 * Lỗi: "@PROV ERR <CMD> <mã 1 byte>", mã xem prov_err_t trong provision_console.c.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_PROVISION_CONSOLE_
#define H_PROVISION_CONSOLE_

#ifdef __cplusplus
extern "C" {
#endif

/* UART dùng cho console (cổng CH343 thường là UART0). */
#ifndef PROV_UART_NUM
#define PROV_UART_NUM            0
#endif

/* GPIO nút xác nhận vật lý cho ERASE (nút BOOT = GPIO9 trên DevKitC-1, mức thấp
 * khi nhấn). Phải GIỮ nút lúc Door nhận lệnh ERASE. */
#ifndef PROV_ERASE_BUTTON_GPIO
#define PROV_ERASE_BUTTON_GPIO   9
#endif

/* 1: cho phép INJECT_KD qua UART để test. PHẢI đặt 0 khi triển khai thật. */
#ifndef PROV_ENABLE_INJECT_KD
#define PROV_ENABLE_INJECT_KD    1
#endif

/* Tạo task console. Gọi sau provision_store_init(). Trả 0 nếu OK. */
int provision_console_start(void);

#ifdef __cplusplus
}
#endif

#endif /* H_PROVISION_CONSOLE_ */