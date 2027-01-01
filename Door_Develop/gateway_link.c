/*
 * Door Node: Wi-Fi STA + TCP client tới Gateway (xem gateway_link.h)
 *
 * Mất Gateway không ảnh hưởng BLE: cửa vẫn phục vụ Robot bình thường.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gateway_link.h"

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "lwip/sockets.h"

#include "gw_link.h"

#define TAG          "DOOR_GWLINK"
#define GOT_IP       BIT0
#define FW_MAJOR     1U
#define FW_MINOR     0U

static EventGroupHandle_t events;
static esp_netif_t *sta_netif;
static uint16_t my_door_id;

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *e = data;
        ESP_LOGI(TAG, "Da vao AP, Gateway " IPSTR, IP2STR(&e->ip_info.gw));
        xEventGroupSetBits(events, GOT_IP);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        const wifi_event_sta_disconnected_t *e = data;
        ESP_LOGW(TAG, "Chua vao duoc AP, reason=%d", e->reason);
        xEventGroupClearBits(events, GOT_IP);
    }
}

static int64_t now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static bool send_frame(int fd, uint8_t type, const uint8_t *pl, size_t len)
{
    uint8_t out[GW_HDR_LEN + GW_MAX_PAYLOAD];
    size_t n = gw_frame(out, type, pl, len);

    return n > 0U && send(fd, out, n, 0) == (int)n;
}

#define QUEUE_LEN    64
#define RESEND_MS    3000
#define CACHE_LEN    8

typedef struct {
    uint32_t seq, command_id;
    uint16_t robot_id;
    uint8_t  action, phase, status, error;
    int64_t  created_ms;
} log_item_t;

static QueueHandle_t log_queue;
static uint32_t boot_id, next_seq;
static portMUX_TYPE log_lock = portMUX_INITIALIZER_UNLOCKED;
static struct { uint16_t robot_id; uint32_t command_id; uint8_t action; } cache[CACHE_LEN];
static uint8_t cache_next;

void gateway_link_log(uint16_t robot_id, uint32_t command_id, uint8_t action,
                      uint8_t phase, uint8_t status, uint8_t error)
{
    log_item_t it = { .command_id = command_id, .robot_id = robot_id, .action = action,
                      .phase = phase, .status = status, .error = error,
                      .created_ms = esp_timer_get_time() / 1000 };

    if (log_queue == NULL) {
        return;
    }
    portENTER_CRITICAL(&log_lock);
    it.seq = ++next_seq;
    if (action != 0U) {
        cache[cache_next].robot_id = robot_id;
        cache[cache_next].command_id = command_id;
        cache[cache_next].action = action;
        cache_next = (uint8_t)((cache_next + 1U) % CACHE_LEN);
    } else {
        for (int i = 0; i < CACHE_LEN; ++i) {
            if (cache[i].robot_id == robot_id && cache[i].command_id == command_id) {
                it.action = cache[i].action;
            }
        }
    }
    portEXIT_CRITICAL(&log_lock);
    if (xQueueSend(log_queue, &it, 0) != pdTRUE) {
        ESP_LOGW(TAG, "Hang doi su kien day, bo su kien moi");
    }
}

static void put_le(uint8_t *p, uint32_t v, int n)
{
    for (int i = 0; i < n; ++i) {
        p[i] = (uint8_t)(v >> (8 * i));
    }
}

static bool send_event(int fd, const log_item_t *it)
{
    uint8_t pl[GW_EVENT_LEN];

    put_le(&pl[0], boot_id, 4);
    put_le(&pl[4], it->seq, 4);
    put_le(&pl[8], it->robot_id, 2);
    put_le(&pl[10], it->command_id, 4);
    pl[14] = it->action;
    pl[15] = it->phase;
    pl[16] = it->status;
    pl[17] = it->error;
    put_le(&pl[18], (uint32_t)(esp_timer_get_time() / 1000 - it->created_ms), 4);
    return send_frame(fd, GW_MSG_EVENT, pl, sizeof(pl));
}

/* Gateway luôn là default gateway của mạng AP (thường 192.168.4.1). */
static int tcp_open(void)
{
    esp_netif_ip_info_t ip;
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(GW_TCP_PORT) };
    const struct timeval tv = { .tv_sec = 1 };
    int fd;

    if (esp_netif_get_ip_info(sta_netif, &ip) != ESP_OK) {
        return -1;
    }
    addr.sin_addr.s_addr = ip.gw.addr;
    fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) {
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void session(int fd)
{
    const uint8_t hello[5] = { GW_PROTO_VER, (uint8_t)(my_door_id & 0xFFU),
                               (uint8_t)(my_door_id >> 8), FW_MAJOR, FW_MINOR };
    gw_rx_t rx = { 0 };
    int64_t last_rx = now_ms();
    int64_t last_ping = last_rx;
    uint32_t sent_seq = 0;          /* 0: chưa gửi; kết nối mới thì gửi lại */
    int64_t sent_ms = 0;
    log_item_t it;

    if (!send_frame(fd, GW_MSG_HELLO, hello, sizeof(hello))) {
        return;
    }
    while (xEventGroupGetBits(events) & GOT_IP) {
        uint8_t b;
        int n = recv(fd, &b, 1, 0);       /* lưu lượng rất nhỏ; chờ tối đa 1 s */

        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
            return;
        }
        if (n == 1) {
            size_t len = 0;
            int r = gw_rx_push(&rx, b, &len);

            if (r < 0) {
                return;
            }
            if (r == 1) {
                last_rx = now_ms();
                if (rx.buf[2] == GW_MSG_HELLO_ACK) {
                    ESP_LOGI(TAG, "Da dang ky voi Gateway");
                } else if (rx.buf[2] == GW_MSG_EVENT_ACK && len == 4U) {
                    const uint8_t *a = &rx.buf[GW_HDR_LEN];
                    uint32_t seq = a[0] | ((uint32_t)a[1] << 8) |
                                   ((uint32_t)a[2] << 16) | ((uint32_t)a[3] << 24);

                    /* Chỉ bỏ khỏi hàng đợi khi Gateway đã ghi vào flash. */
                    if (xQueuePeek(log_queue, &it, 0) == pdTRUE && it.seq == seq) {
                        (void)xQueueReceive(log_queue, &it, 0);
                        ESP_LOGI(TAG, "Gateway da luu su kien %lu", (unsigned long)seq);
                    }
                }
            }
        }
        if (xQueuePeek(log_queue, &it, 0) == pdTRUE &&
            (it.seq != sent_seq || now_ms() - sent_ms > RESEND_MS)) {
            if (!send_event(fd, &it)) {
                return;
            }
            sent_seq = it.seq;
            sent_ms = now_ms();
        }
        if (now_ms() - last_rx > GW_DEAD_MS) {
            return;
        }
        if (now_ms() - last_ping >= GW_PING_MS) {
            last_ping = now_ms();
            if (!send_frame(fd, GW_MSG_PING, NULL, 0)) {
                return;
            }
        }
    }
}

static void link_task(void *arg)
{
    (void)arg;

    for (;;) {
        if (!(xEventGroupGetBits(events) & GOT_IP)) {
            esp_wifi_connect();
            xEventGroupWaitBits(events, GOT_IP, pdFALSE, pdTRUE, pdMS_TO_TICKS(10000));
        } else {
            int fd = tcp_open();

            if (fd >= 0) {
                session(fd);
                close(fd);
                ESP_LOGW(TAG, "Mat ket noi Gateway");
            }
        }
        vTaskDelay(pdMS_TO_TICKS(3000));
    }
}

int gateway_link_start(uint16_t door_id)
{
    const wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    wifi_config_t cfg = { 0 };
    esp_err_t err;

    my_door_id = door_id;
    events = xEventGroupCreate();
    if (events == NULL || esp_netif_init() != ESP_OK) {
        return -1;
    }
    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        return -1;
    }
    sta_netif = esp_netif_create_default_wifi_sta();
    strlcpy((char *)cfg.sta.ssid, CONFIG_DOOR_GW_SSID, sizeof(cfg.sta.ssid));
    strlcpy((char *)cfg.sta.password, CONFIG_DOOR_GW_PASSWORD, sizeof(cfg.sta.password));
    cfg.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;

    /* Giữ chế độ tiết kiệm điện mặc định (modem sleep): bắt buộc khi chạy chung BLE. */
    if (sta_netif == NULL || esp_wifi_init(&init) != ESP_OK ||
        esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL) != ESP_OK ||
        esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL) != ESP_OK ||
        esp_wifi_set_mode(WIFI_MODE_STA) != ESP_OK ||
        esp_wifi_set_config(WIFI_IF_STA, &cfg) != ESP_OK ||
        esp_wifi_start() != ESP_OK) {
        ESP_LOGE(TAG, "Khoi tao Wi-Fi that bai");
        return -1;
    }
    boot_id = esp_random();         /* sau esp_wifi_start để đủ ngẫu nhiên */
    log_queue = xQueueCreate(QUEUE_LEN, sizeof(log_item_t));
    if (log_queue == NULL) {
        return -1;
    }
    return xTaskCreate(link_task, "gw_link", 4096, NULL, 4, NULL) == pdPASS ? 0 : -1;
}
