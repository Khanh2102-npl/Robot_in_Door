/*
 * Door Node provisioning console (xem provision_console.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "provision_console.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/uart.h"
#include "esp_chip_info.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "auth_server.h"
#include "door_config.h"
#include "protocol.h"
#include "provision_kd.h"
#include "provision_store.h"

#define TAG                 "DOOR_PROVCON"
#define PROV_LINE_MAX       256U
#define PROV_PAYLOAD_MAX    80U
#define PROV_PROTO_VER      1U
#define PROV_FW_MAJOR       1U
#define PROV_FW_MINOR       0U
#define PROV_TASK_STACK     4096
#define PROV_TASK_PRIORITY  3

typedef enum {
    E_CRC       = 0x01,
    E_FORMAT    = 0x02,
    E_UNKNOWN   = 0x03,
    E_EXISTS    = 0x04,   /* đã có Kp */
    E_NOT_PROV  = 0x05,
    E_STORAGE   = 0x06,
    E_CONFIRM   = 0x07,   /* chưa giữ nút BOOT */
    E_DOOR_ID   = 0x08,   /* door_id khác DOOR_NODE_ID của firmware */
    E_KD_AUTH   = 0x09,
    E_KD_REPLAY = 0x0A,
    E_KD_KEYID  = 0x0B,
    E_DISABLED  = 0x0C,
    E_KD_FORMAT = 0x0D
} prov_err_t;

/* -------------------------------------------------------------------------- */
/* CRC và hex                                                                 */
/* -------------------------------------------------------------------------- */
static uint16_t crc16_ccitt(const uint8_t *data, size_t len)
{
    uint16_t crc = 0xFFFFU;

    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint16_t)((uint16_t)data[i] << 8);
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 0x8000U) ? (uint16_t)((crc << 1) ^ 0x1021U) : (uint16_t)(crc << 1);
        }
    }
    return crc;
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* Trả số byte, hoặc -1 nếu sai. "-" là rỗng. */
static int hex_decode(const char *hex, uint8_t *out, size_t out_max)
{
    size_t n = strlen(hex);

    if (n == 1U && hex[0] == '-') {
        return 0;
    }
    if (n == 0U || (n % 2U) != 0U || (n / 2U) > out_max) {
        return -1;
    }
    for (size_t i = 0; i < n / 2U; ++i) {
        int hi = hex_val(hex[2U * i]);
        int lo = hex_val(hex[2U * i + 1U]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(n / 2U);
}

/* -------------------------------------------------------------------------- */
/* Gửi phản hồi: một lần uart_write_bytes để ít bị log chen ngang             */
/* -------------------------------------------------------------------------- */
static void send_reply(const char *status, const char *cmd, const uint8_t *payload, size_t len)
{
    static const char HEX[] = "0123456789ABCDEF";
    char line[PROV_LINE_MAX];
    size_t pos = 0U;
    size_t body_start;
    uint16_t crc;
    int n;

    n = snprintf(line, sizeof(line), "@PROV ");
    pos = (size_t)n;
    body_start = pos;
    n = snprintf(&line[pos], sizeof(line) - pos, "%s %s ", status, cmd);
    pos += (size_t)n;
    if (len == 0U) {
        line[pos++] = '-';
    } else {
        for (size_t i = 0; i < len && pos + 2U < sizeof(line) - 12U; ++i) {
            line[pos++] = HEX[payload[i] >> 4];
            line[pos++] = HEX[payload[i] & 0x0FU];
        }
    }
    crc = crc16_ccitt((const uint8_t *)&line[body_start], pos - body_start);
    n = snprintf(&line[pos], sizeof(line) - pos, " *%04X\n", (unsigned)crc);
    pos += (size_t)n;
    uart_write_bytes(PROV_UART_NUM, line, pos);
}

static void send_ok(const char *cmd, const uint8_t *payload, size_t len)
{
    send_reply("OK", cmd, payload, len);
}

static void send_err(const char *cmd, prov_err_t code)
{
    uint8_t c = (uint8_t)code;

    send_reply("ERR", cmd, &c, 1U);
}

/* -------------------------------------------------------------------------- */
/* Xử lý lệnh                                                                 */
/* -------------------------------------------------------------------------- */
static bool erase_button_pressed(void)
{
    return gpio_get_level((gpio_num_t)PROV_ERASE_BUTTON_GPIO) == 0;
}

static void cmd_hello(void)
{
    uint8_t out[13];
    uint8_t mac[6] = {0};
    esp_chip_info_t chip;
    uint16_t door_id = 0U;

    esp_chip_info(&chip);
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    (void)provision_store_get_kp(&door_id, NULL, NULL);

    out[0] = PROV_PROTO_VER;
    out[1] = (uint8_t)chip.model;               /* ESP32-C6 = 13 */
    out[2] = PROV_FW_MAJOR;
    out[3] = PROV_FW_MINOR;
    out[4] = provision_store_has_kp() ? 1U : 0U;
    memcpy(&out[5], mac, 6);
    protocol_write_u16_le(&out[11], door_id);
    send_ok("HELLO", out, sizeof(out));
}

static void cmd_set_kp(const uint8_t *pl, int len)
{
    uint16_t door_id;
    uint32_t key_id;
    uint8_t kcv[PROV_KCV_LEN];
    int rc;

    if (len != 38) {
        send_err("SET_KP", E_FORMAT);
        return;
    }
    door_id = protocol_read_u16_le(&pl[0]);
    key_id = protocol_read_u32_le(&pl[2]);
    if (door_id == 0U || key_id == 0U) {
        send_err("SET_KP", E_FORMAT);
        return;
    }
    if (door_id != (uint16_t)DOOR_NODE_ID) {
        /* door_id trong firmware còn là hằng số biên dịch (door_config.h). */
        send_err("SET_KP", E_DOOR_ID);
        return;
    }
    rc = provision_store_set_kp(door_id, key_id, &pl[6]);
    if (rc == PROV_ERR_EXISTS) {
        send_err("SET_KP", E_EXISTS);
        return;
    }
    if (rc != PROV_OK || provision_store_compute_kcv(kcv) != PROV_OK) {
        send_err("SET_KP", E_STORAGE);
        return;
    }
    ESP_LOGW(TAG, "Da nap Kp (door_id=0x%04X key_id=%lu)", (unsigned)door_id,
             (unsigned long)key_id);
    send_ok("SET_KP", kcv, sizeof(kcv));
}

static void cmd_status(void)
{
    uint8_t out[16] = {0};
    uint16_t door_id = 0U;
    uint32_t key_id = 0U;
    uint32_t kd_version = 0U;
    uint8_t kcv[PROV_KCV_LEN] = {0};
    bool has_kp = (provision_store_get_kp(&door_id, &key_id, NULL) == PROV_OK);
    bool has_kd = provision_store_get_kd(&kd_version, NULL);

    if (has_kp) {
        (void)provision_store_compute_kcv(kcv);
    }
    out[0] = has_kp ? 1U : 0U;
    protocol_write_u16_le(&out[1], door_id);
    protocol_write_u32_le(&out[3], key_id);
    out[7] = has_kd ? 1U : 0U;
    protocol_write_u32_le(&out[8], kd_version);
    memcpy(&out[12], kcv, PROV_KCV_LEN);
    send_ok("STATUS", out, sizeof(out));
}

static void cmd_erase(void)
{
    if (!erase_button_pressed()) {
        send_err("ERASE", E_CONFIRM);
        return;
    }
    if (provision_store_erase() != PROV_OK) {
        send_err("ERASE", E_STORAGE);
        return;
    }
    auth_clear_kd();
    ESP_LOGW(TAG, "Da xoa Kp va Kd (re-provision)");
    send_ok("ERASE", NULL, 0U);
}

static void cmd_inject_kd(const uint8_t *pl, int len)
{
    uint32_t version = 0U;
    uint8_t out[4];
    kd_result_t r;

#if !PROV_ENABLE_INJECT_KD
    (void)pl; (void)len; (void)version; (void)out; (void)r;
    send_err("INJECT_KD", E_DISABLED);
#else
    r = provision_kd_install(pl, (size_t)len, &version);
    switch (r) {
    case KD_OK:
        protocol_write_u32_le(out, version);
        send_ok("INJECT_KD", out, sizeof(out));
        break;
    case KD_ERR_LEN:
    case KD_ERR_FMT:    send_err("INJECT_KD", E_KD_FORMAT); break;
    case KD_ERR_NO_KP:  send_err("INJECT_KD", E_NOT_PROV);  break;
    case KD_ERR_DOOR:   send_err("INJECT_KD", E_DOOR_ID);   break;
    case KD_ERR_KEY_ID: send_err("INJECT_KD", E_KD_KEYID);  break;
    case KD_ERR_AUTH:   send_err("INJECT_KD", E_KD_AUTH);   break;
    case KD_ERR_REPLAY: send_err("INJECT_KD", E_KD_REPLAY); break;
    default:            send_err("INJECT_KD", E_STORAGE);   break;
    }
#endif
}

static void handle_line(char *line)
{
    char body[PROV_LINE_MAX];
    uint8_t payload[PROV_PAYLOAD_MAX];
    char *start = strstr(line, "@PROV ");
    char *star;
    char *cmd;
    char *hex;
    size_t body_len;
    unsigned crc_rx;
    int plen;

    if (start == NULL) {
        return;                                 /* không phải dòng provisioning */
    }
    start += 6;
    star = strrchr(start, '*');
    if (star == NULL || star < start + 2 || *(star - 1) != ' ' ||
        sscanf(star + 1, "%4x", &crc_rx) != 1) {
        send_err("?", E_FORMAT);
        return;
    }
    body_len = (size_t)(star - 1 - start);
    if (body_len == 0U || body_len >= sizeof(body)) {
        send_err("?", E_FORMAT);
        return;
    }
    memcpy(body, start, body_len);
    body[body_len] = '\0';

    cmd = body;
    hex = strchr(body, ' ');
    if (hex == NULL) {
        send_err("?", E_FORMAT);
        return;
    }
    *hex++ = '\0';

    if (crc16_ccitt((const uint8_t *)start, body_len) != (uint16_t)crc_rx) {
        send_err(cmd, E_CRC);
        return;
    }
    plen = hex_decode(hex, payload, sizeof(payload));
    if (plen < 0) {
        send_err(cmd, E_FORMAT);
        return;
    }

    if (strcmp(cmd, "HELLO") == 0)            cmd_hello();
    else if (strcmp(cmd, "SET_KP") == 0)      cmd_set_kp(payload, plen);
    else if (strcmp(cmd, "STATUS") == 0)      cmd_status();
    else if (strcmp(cmd, "ERASE") == 0)       cmd_erase();
    else if (strcmp(cmd, "INJECT_KD") == 0)   cmd_inject_kd(payload, plen);
    else                                      send_err(cmd, E_UNKNOWN);

    memset(payload, 0, sizeof(payload));        /* payload có thể chứa Kp */
    memset(body, 0, sizeof(body));
}

/* -------------------------------------------------------------------------- */
/* Task                                                                       */
/* -------------------------------------------------------------------------- */
static void console_task(void *arg)
{
    char line[PROV_LINE_MAX];
    size_t n = 0U;
    bool overflow = false;
    uint8_t c;

    (void)arg;
    for (;;) {
        if (uart_read_bytes(PROV_UART_NUM, &c, 1, portMAX_DELAY) != 1) {
            continue;
        }
        if (c == '\r') {
            continue;
        }
        if (c == '\n') {
            if (!overflow && n > 0U) {
                line[n] = '\0';
                handle_line(line);
            }
            memset(line, 0, sizeof(line));      /* dòng có thể chứa Kp */
            n = 0U;
            overflow = false;
            continue;
        }
        if (n < sizeof(line) - 1U) {
            line[n++] = (char)c;
        } else {
            overflow = true;
        }
    }
}

int provision_console_start(void)
{
    const gpio_config_t btn = {
        .pin_bit_mask = 1ULL << PROV_ERASE_BUTTON_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    esp_err_t err;

    if (gpio_config(&btn) != ESP_OK) {
        ESP_LOGE(TAG, "Khong cau hinh duoc GPIO nut xac nhan");
        return -1;
    }
    err = uart_driver_install(PROV_UART_NUM, 512, 0, 0, NULL, 0);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {   /* INVALID_STATE: đã cài */
        ESP_LOGE(TAG, "uart_driver_install that bai: %s", esp_err_to_name(err));
        return -1;
    }
    if (xTaskCreate(console_task, "prov_console", PROV_TASK_STACK, NULL,
                    PROV_TASK_PRIORITY, NULL) != pdPASS) {
        ESP_LOGE(TAG, "Khong tao duoc task console");
        return -1;
    }
#if PROV_ENABLE_INJECT_KD
    ESP_LOGW(TAG, "*** PROV_ENABLE_INJECT_KD=1: chi de thu nghiem ***");
#endif
    ESP_LOGI(TAG, "Provisioning console san sang tren UART%d", (int)PROV_UART_NUM);
    return 0;
}