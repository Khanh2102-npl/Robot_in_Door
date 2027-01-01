#include "event_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "nvs_flash.h"

#define TAG          "GW_LOG"
#define PART         "evlog"
#define NS           "ev"
#define MAX_RECORDS  3000U          /* phân vùng 512 KB; đầy thì bỏ bản cũ nhất */
#define VALID_TIME   1700000000

static nvs_handle_t nvs;
static SemaphoreHandle_t lock;
static uint32_t head = 1, tail = 1; /* [head, tail) là các bản ghi đang chờ */

static void key_of(uint32_t seq, char key[12])
{
    snprintf(key, 12, "%08lx", (unsigned long)seq);
}

static void erase_head_locked(void)
{
    char key[12];

    key_of(head, key);
    (void)nvs_erase_key(nvs, key);
    (void)nvs_commit(nvs);
    head++;
}

esp_err_t event_log_init(void)
{
    nvs_iterator_t it = NULL;
    uint32_t min = UINT32_MAX, max = 0;
    esp_err_t err = nvs_flash_init_partition(PART);

    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase_partition(PART));
        err = nvs_flash_init_partition(PART);
    }
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_open_from_partition(PART, NS, NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        return err;
    }
    lock = xSemaphoreCreateMutex();
    if (lock == NULL) {
        return ESP_ERR_NO_MEM;
    }
    /* Khôi phục head/tail từ các khóa còn lại sau khi khởi động lại. */
    err = nvs_entry_find(PART, NS, NVS_TYPE_BLOB, &it);
    while (err == ESP_OK) {
        nvs_entry_info_t info;
        nvs_entry_info(it, &info);
        uint32_t seq = (uint32_t)strtoul(info.key, NULL, 16);
        min = seq < min ? seq : min;
        max = seq > max ? seq : max;
        err = nvs_entry_next(&it);
    }
    nvs_release_iterator(it);
    if (max != 0) {
        head = min;
        tail = max + 1;
    }
    ESP_LOGI(TAG, "Con %lu ban ghi chua gui", (unsigned long)(tail - head));
    return ESP_OK;
}

int event_log_append(uint16_t door_id, const uint8_t event[GW_EVENT_LEN])
{
    event_rec_t rec;
    time_t now = time(NULL);
    uint32_t age_ms;
    char key[12];
    int rc = -1;

    memset(&rec, 0, sizeof(rec));
    memcpy(&age_ms, &event[18], 4);     /* ESP32 là Little Endian */
    rec.time = now > VALID_TIME ? (uint32_t)now - age_ms / 1000U : 0U;
    rec.door_id = door_id;
    memcpy(rec.event, event, GW_EVENT_LEN);

    xSemaphoreTake(lock, portMAX_DELAY);
    if (tail - head >= MAX_RECORDS) {
        ESP_LOGW(TAG, "Bo nho day, bo ban ghi cu nhat");
        erase_head_locked();
    }
    key_of(tail, key);
    if (nvs_set_blob(nvs, key, &rec, sizeof(rec)) == ESP_OK && nvs_commit(nvs) == ESP_OK) {
        tail++;
        rc = 0;
        ESP_LOGI(TAG, "Da ghi su kien Door 0x%04X, dang cho gui: %lu",
                 door_id, (unsigned long)(tail - head));
    } else {
        ESP_LOGE(TAG, "Ghi su kien that bai");
    }
    xSemaphoreGive(lock);
    return rc;
}

bool event_log_peek(uint32_t *seq, event_rec_t *out)
{
    bool found = false;

    xSemaphoreTake(lock, portMAX_DELAY);
    while (head != tail && !found) {
        char key[12];
        size_t len = sizeof(*out);

        key_of(head, key);
        if (nvs_get_blob(nvs, key, out, &len) == ESP_OK && len == sizeof(*out)) {
            *seq = head;
            found = true;
        } else {
            erase_head_locked();        /* bản ghi hỏng: bỏ qua */
        }
    }
    xSemaphoreGive(lock);
    return found;
}

void event_log_pop(uint32_t seq)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    if (head != tail && seq == head) {
        erase_head_locked();
    }
    xSemaphoreGive(lock);
}
