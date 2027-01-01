/* Gateway ESP32-C6: chỉ khởi tạo các module theo thứ tự. */
#include "esp_log.h"
#include "nvs_flash.h"

#include "door_server.h"
#include "event_log.h"
#include "uplink.h"
#include "gw_wifi.h"

void app_main(void)
{
    esp_err_t err = nvs_flash_init();

    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);

    ESP_ERROR_CHECK(event_log_init());
    gw_wifi_start();
    if (uplink_start() != 0) {
        ESP_LOGE("GATEWAY", "Khong khoi dong duoc MQTT");
    }
    if (door_server_start() != 0) {
        ESP_LOGE("GATEWAY", "Khong khoi dong duoc door_server");
    }
}
