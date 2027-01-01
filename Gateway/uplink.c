/*
 * gw/<id>/event  lên    JSON một sự kiện
 * gw/<id>/ack    xuống  seq mà server ĐÃ lưu vào database
 * gw/<id>/time   xuống  Unix time (mạng không có Internet nên server cấp giờ)
 * gw/<id>/status lên    online / offline (retained, last will)
 */
#include "uplink.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mqtt_client.h"

#include "event_log.h"

#define TAG          "GW_MQTT"
#define TOPIC(s)     "gw/" CONFIG_GW_ID "/" s
#define RESEND_MS    5000

static esp_mqtt_client_handle_t client;
static TaskHandle_t task;
static volatile bool connected;
static volatile uint32_t acked;

static bool topic_is(const esp_mqtt_event_handle_t e, const char *topic)
{
    return e->topic_len == (int)strlen(topic) && memcmp(e->topic, topic, e->topic_len) == 0;
}

static void on_mqtt(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    esp_mqtt_event_handle_t e = data;

    (void)arg;
    (void)base;
    if (id == MQTT_EVENT_CONNECTED) {
        esp_mqtt_client_subscribe(client, TOPIC("ack"), 1);
        esp_mqtt_client_subscribe(client, TOPIC("time"), 0);
        esp_mqtt_client_publish(client, TOPIC("status"), "online", 0, 1, 1);
        connected = true;
        ESP_LOGI(TAG, "Da ket noi broker");
        xTaskNotifyGive(task);
    } else if (id == MQTT_EVENT_DISCONNECTED) {
        connected = false;
    } else if (id == MQTT_EVENT_DATA) {
        char num[16] = { 0 };

        if (e->data_len <= 0 || e->data_len >= (int)sizeof(num)) {
            return;
        }
        memcpy(num, e->data, e->data_len);
        if (topic_is(e, TOPIC("ack"))) {
            acked = strtoul(num, NULL, 10);
            xTaskNotifyGive(task);
        } else if (topic_is(e, TOPIC("time"))) {
            struct timeval tv = { .tv_sec = (time_t)strtoul(num, NULL, 10) };
            settimeofday(&tv, NULL);
        }
    }
}

static unsigned long u32(const uint8_t *p)
{
    return (unsigned long)p[0] | ((unsigned long)p[1] << 8) |
           ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24);
}

static void uplink_task(void *arg)
{
    (void)arg;
    for (;;) {
        event_rec_t r;
        uint32_t seq;

        if (!connected || !event_log_peek(&seq, &r)) {
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(1000));
            continue;
        }
        const uint8_t *p = r.event;
        char json[256];

        snprintf(json, sizeof(json),
                 "{\"seq\":%lu,\"time\":%lu,\"door_id\":%u,\"boot_id\":%lu,\"door_seq\":%lu,"
                 "\"robot_id\":%u,\"command_id\":%lu,\"action\":%u,\"phase\":%u,"
                 "\"status\":%u,\"error\":%u}",
                 (unsigned long)seq, (unsigned long)r.time, r.door_id, u32(&p[0]), u32(&p[4]),
                 (unsigned)(p[8] | (p[9] << 8)), u32(&p[10]), p[14], p[15], p[16], p[17]);
        acked = 0;
        esp_mqtt_client_publish(client, TOPIC("event"), json, 0, 1, 0);

        /* Chờ server xác nhận đã lưu; quá hạn thì gửi lại. */
        TickType_t start = xTaskGetTickCount();
        while (connected && acked != seq &&
               xTaskGetTickCount() - start < pdMS_TO_TICKS(RESEND_MS)) {
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(500));
        }
        if (acked == seq) {
            event_log_pop(seq);
            ESP_LOGI(TAG, "Server da luu, xoa ban ghi %lu", (unsigned long)seq);
        }
    }
}

int uplink_start(void)
{
    const esp_mqtt_client_config_t cfg = {
        .broker.address.uri = CONFIG_GW_MQTT_URI,
        .credentials.username = CONFIG_GW_MQTT_USER,
        .credentials.authentication.password = CONFIG_GW_MQTT_PASSWORD,
        .session.last_will = { .topic = TOPIC("status"), .msg = "offline", .qos = 1, .retain = 1 },
        .session.keepalive = 30,
    };

    client = esp_mqtt_client_init(&cfg);
    if (client == NULL ||
        xTaskCreate(uplink_task, "uplink", 4096, NULL, 4, &task) != pdPASS) {
        return -1;
    }
    esp_mqtt_client_register_event(client, ESP_EVENT_ANY_ID, on_mqtt, NULL);
    return esp_mqtt_client_start(client) == ESP_OK ? 0 : -1;
}
