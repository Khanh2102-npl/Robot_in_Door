/*
 * Robot provisioning console (UART0 / cổng CH343)
 *
 * Cùng giao thức dòng văn bản với Door (xem provision_console.h bên Door), chỉ
 * khác tập lệnh. Mỗi dòng kết thúc '\n'. Dòng log ESP_LOG không có tiền tố
 * "@PROV " nên Station bỏ qua.
 *
 *   Station -> Robot:  @PROV <CMD> <HEX|-> *<CRC16>
 *   Robot -> Station:  @PROV <OK|ERR> <CMD> <HEX|-> *<CRC16>
 *
 * CRC16 = CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF) tính trên phần nằm giữa
 * "@PROV " và " *", tức "CMD HEX" cho lệnh và "OK CMD HEX" cho phản hồi.
 * HEX là chữ hoa, "-" nghĩa là rỗng. CRC viết 4 chữ số hex hoa.
 *
 * Lệnh và payload (số nguyên Little Endian):
 *   HELLO      -                          -> ver(1) chip(1) fw_major(1) fw_minor(1)
 *                                            state(1: 0=UNPROV 1=PROV) mac(6)
 *                                            robot_id(2) role(1: =1, Robot)
 *   SET_ROBOT  robot_id(2) key_id(4) Ka(32) -> KCV(4)    (chỉ khi chưa có danh tính)
 *   STATUS     -                          -> state(1) robot_id(2) key_id(4) KCV(4)
 *   ERASE      -                          -> -           (cần giữ nút BOOT)
 *
 * HELLO của Robot dài 14 byte (Door: 13 byte, không có byte role) để Station
 * nhận ra mình đang nói chuyện với Robot hay Door.
 *
 * Lỗi: "@PROV ERR <CMD> <mã 1 byte>", mã giống Door (xem ERR_NAMES trong
 * provision_station.py): 01 CRC, 02 định dạng, 03 lệnh lạ, 04 đã có danh tính,
 * 05 chưa có danh tính, 06 lỗi lưu trữ, 07 chưa giữ nút BOOT.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef H_ROBOT_PROVISION_CONSOLE_
#define H_ROBOT_PROVISION_CONSOLE_

#ifdef __cplusplus
extern "C" {
#endif

/* UART dùng cho console (cổng CH343 thường là UART0). */
#ifndef ROBOT_PROV_UART_NUM
#define ROBOT_PROV_UART_NUM            0
#endif

/* GPIO nút xác nhận vật lý cho ERASE (nút BOOT = GPIO9 trên DevKitC-1, mức thấp
 * khi nhấn). Phải GIỮ nút lúc Robot nhận lệnh ERASE. */
#ifndef ROBOT_PROV_ERASE_BUTTON_GPIO
#define ROBOT_PROV_ERASE_BUTTON_GPIO   9
#endif

/* Tạo task console. Gọi sau robot_store_init(). Trả 0 nếu OK. */
int robot_provision_console_start(void);

#ifdef __cplusplus
}
#endif

#endif /* H_ROBOT_PROVISION_CONSOLE_ */