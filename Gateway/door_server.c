/*
 * Gateway: TCP server cho các Door (một task, dùng select).
 *
 * Bước 1 chưa xác thực Door ở tầng TCP, chỉ dựa vào mật khẩu WPA2 của AP.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "door_server.h"

#include <stdbool.h>
#include <unistd.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"

#include "event_log.h"
#include "gw_link.h"

#define TAG          "GW_DOOR"
#define MAX_DOORS    4

typedef struct {
    int      fd;             /* -1: trống */
    uint16_t door_id;        /* 0: chưa HELLO */
    int64_t  last_rx_ms;
    gw_rx_t  rx;
} door_conn_t;

static door_conn_t doors[MAX_DOORS];

static int64_t now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static void drop(door_conn_t *d, const char *why)
{
    ESP_LOGW(TAG, "Door 0x%04X ngat: %s", d->door_id, why);
    close(d->fd);
    d->fd = -1;
}

static bool send_frame(door_conn_t *d, uint8_t type, const uint8_t *pl, size_t len)
{
    uint8_t out[GW_HDR_LEN + GW_MAX_PAYLOAD];
    size_t n = gw_frame(out, type, pl, len);

    /* Khung nhỏ: gửi không hết coi như kết nối hỏng. */
    return n > 0U && send(d->fd, out, n, 0) == (int)n;
}

static bool handle_frame(door_conn_t *d, uint8_t type, const uint8_t *pl, size_t len)
{
    const uint8_t ver = GW_PROTO_VER;

    if (type == GW_MSG_HELLO) {
        if (len != 5U || pl[0] != GW_PROTO_VER) {
            return false;
        }
        uint16_t id = (uint16_t)(pl[1] | (pl[2] << 8));
        if (id == 0U) {
            return false;
        }
        /* Door khởi động lại: bỏ kết nối treo cũ cùng door_id. */
        for (int i = 0; i < MAX_DOORS; ++i) {
            if (&doors[i] != d && doors[i].fd >= 0 && doors[i].door_id == id) {
                drop(&doors[i], "Door ket noi lai");
            }
        }
        d->door_id = id;
        ESP_LOGI(TAG, "Door 0x%04X online, fw %u.%u", id, pl[3], pl[4]);
        return send_frame(d, GW_MSG_HELLO_ACK, &ver, 1);
    }
    if (d->door_id == 0U) {
        return false;           /* phải HELLO trước */
    }
    if (type == GW_MSG_PING) {
        return send_frame(d, GW_MSG_PONG, NULL, 0);
    }
    if (type == GW_MSG_EVENT) {
        if (len != GW_EVENT_LEN) {
            return false;
        }
        /* Ghi lỗi thì không ACK, Door sẽ gửi lại. */
        if (event_log_append(d->door_id, pl) != 0) {
            return true;
        }
        return send_frame(d, GW_MSG_EVENT_ACK, &pl[4], 4);
    }
    return true;                /* loại chưa biết: bỏ qua */
}

static void on_readable(door_conn_t *d)
{
    uint8_t chunk[128];
    int n = recv(d->fd, chunk, sizeof(chunk), 0);

    if (n <= 0) {
        drop(d, "dong ket noi");
        return;
    }
    d->last_rx_ms = now_ms();
    for (int i = 0; i < n; ++i) {
        size_t len = 0;
        int r = gw_rx_push(&d->rx, chunk[i], &len);

        if (r < 0 || (r == 1 && !handle_frame(d, d->rx.buf[2], &d->rx.buf[GW_HDR_LEN], len))) {
            drop(d, "khung tin sai");
            return;
        }
    }
}

static void accept_door(int listen_fd)
{
    int fd = accept(listen_fd, NULL, NULL);
    const struct timeval tv = { .tv_sec = 2 };

    if (fd < 0) {
        return;
    }
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    for (int i = 0; i < MAX_DOORS; ++i) {
        if (doors[i].fd < 0) {
            doors[i] = (door_conn_t){ .fd = fd, .last_rx_ms = now_ms() };
            return;
        }
    }
    close(fd);
}

static void server_task(void *arg)
{
    int listen_fd = (int)(intptr_t)arg;

    for (;;) {
        fd_set set;
        int max_fd = listen_fd;
        struct timeval tv = { .tv_sec = 1 };

        FD_ZERO(&set);
        FD_SET(listen_fd, &set);
        for (int i = 0; i < MAX_DOORS; ++i) {
            if (doors[i].fd >= 0) {
                FD_SET(doors[i].fd, &set);
                if (doors[i].fd > max_fd) {
                    max_fd = doors[i].fd;
                }
            }
        }
        if (select(max_fd + 1, &set, NULL, NULL, &tv) < 0) {
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        for (int i = 0; i < MAX_DOORS; ++i) {
            if (doors[i].fd >= 0 && FD_ISSET(doors[i].fd, &set)) {
                on_readable(&doors[i]);
            }
            if (doors[i].fd >= 0 && now_ms() - doors[i].last_rx_ms > GW_DEAD_MS) {
                drop(&doors[i], "qua han");
            }
        }
        if (FD_ISSET(listen_fd, &set)) {
            accept_door(listen_fd);
        }
    }
}

int door_server_start(void)
{
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(GW_TCP_PORT),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);

    for (int i = 0; i < MAX_DOORS; ++i) {
        doors[i].fd = -1;
    }
    if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, MAX_DOORS) != 0) {
        ESP_LOGE(TAG, "Khong mo duoc TCP server");
        if (fd >= 0) {
            close(fd);
        }
        return -1;
    }
    if (xTaskCreate(server_task, "door_server", 6144, (void *)(intptr_t)fd, 5, NULL) != pdPASS) {
        close(fd);
        return -1;
    }
    ESP_LOGI(TAG, "Cho Door tai cong %d", GW_TCP_PORT);
    return 0;
}
