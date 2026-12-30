/*
 * Gateway Wi-Fi, dựa trên ví dụ softap_sta của ESP-IDF.
 *
 * SPDX-License-Identifier: Unlicense OR CC0-1.0
 */
#include "gw_wifi.h"

#include <string.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_wifi.h"

#define TAG_AP        "GW_AP"
#define TAG_STA       "GW_STA"
#define RETRY_MIN_MS  2000U
#define RETRY_MAX_MS  60000U

static esp_timer_handle_t retry_timer;
static uint32_t retry_ms = RETRY_MIN_MS;

static void retry_cb(void *arg)
{
    (void)arg;
    esp_wifi_connect();
}

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    const bool use_sta = strlen(CONFIG_ESP_WIFI_REMOTE_AP_SSID) > 0;

    if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STACONNECTED) {
        const wifi_event_ap_staconnected_t *e = data;
        ESP_LOGI(TAG_AP, "Station " MACSTR " vao, AID=%d", MAC2STR(e->mac), e->aid);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STADISCONNECTED) {
        const wifi_event_ap_stadisconnected_t *e = data;
        ESP_LOGW(TAG_AP, "Station " MACSTR " roi, reason=%d", MAC2STR(e->mac), e->reason);
    } else if (use_sta && base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (use_sta && base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        /* Giãn dần: quét tìm router quá dày làm AP của Door bị gián đoạn. */
        ESP_LOGW(TAG_STA, "Mat router, thu lai sau %lu ms", (unsigned long)retry_ms);
        esp_timer_stop(retry_timer);
        esp_timer_start_once(retry_timer, (uint64_t)retry_ms * 1000ULL);
        retry_ms = (retry_ms * 2U > RETRY_MAX_MS) ? RETRY_MAX_MS : retry_ms * 2U;
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *e = data;
        retry_ms = RETRY_MIN_MS;
        ESP_LOGI(TAG_STA, "Got IP: " IPSTR, IP2STR(&e->ip_info.ip));
    }
}

static void init_softap(void)
{
    wifi_config_t cfg = {
        .ap = {
            .ssid = CONFIG_ESP_WIFI_AP_SSID,
            .ssid_len = strlen(CONFIG_ESP_WIFI_AP_SSID),
            .password = CONFIG_ESP_WIFI_AP_PASSWORD,
            .channel = CONFIG_ESP_WIFI_AP_CHANNEL,
            .max_connection = CONFIG_ESP_MAX_STA_CONN_AP,
            .authmode = WIFI_AUTH_WPA2_PSK,
        },
    };

    /* Khác ví dụ gốc: không cho mở AP không mật khẩu, vì TCP chưa xác thực Door. */
    if (strlen(CONFIG_ESP_WIFI_AP_PASSWORD) < 8) {
        ESP_LOGE(TAG_AP, "Mat khau AP phai >= 8 ky tu");
        abort();
    }
    esp_netif_create_default_wifi_ap();
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &cfg));
    ESP_LOGI(TAG_AP, "SSID:%s kenh:%d", CONFIG_ESP_WIFI_AP_SSID, CONFIG_ESP_WIFI_AP_CHANNEL);
}

static void init_sta(void)
{
    wifi_config_t cfg = {
        .sta = {
            .ssid = CONFIG_ESP_WIFI_REMOTE_AP_SSID,
            .password = CONFIG_ESP_WIFI_REMOTE_AP_PASSWORD,
            .scan_method = WIFI_ALL_CHANNEL_SCAN,
        },
    };

    esp_netif_create_default_wifi_sta();
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &cfg));
}

void gw_wifi_start(void)
{
    const wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    const esp_timer_create_args_t timer = { .callback = retry_cb, .name = "sta_retry" };
    const bool use_sta = strlen(CONFIG_ESP_WIFI_REMOTE_AP_SSID) > 0;

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(esp_timer_create(&timer, &retry_timer));
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL));
    ESP_ERROR_CHECK(esp_wifi_set_mode(use_sta ? WIFI_MODE_APSTA : WIFI_MODE_AP));
    init_softap();
    if (use_sta) {
        init_sta();
    }
    ESP_ERROR_CHECK(esp_wifi_start());
}
