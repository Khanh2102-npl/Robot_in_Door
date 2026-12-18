/*
 * Robot Kr client (xem kr_client.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kr_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "esp_crt_bundle.h"
#include "esp_event.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/semphr.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

#include "protocol.h"
#include "robot_config.h"

#define TAG             "ROBOT_KR"
#define NVS_NAMESPACE   "robot_key"
#define KR_REC_LEN      (4U + KR_LEN)          /* version(4 LE) | Kr(32) */
#define RESP_MAX        512U

#define WIFI_CONNECTED_BIT  BIT0
#define WIFI_FAIL_BIT       BIT1

/* Ô nhớ Kr đang dùng (một Door tại một thời điểm; Door khác được nạp từ NVS). */
static struct {
    bool     valid;
    bool     dirty;                 /* vừa xin từ server, chưa ghi NVS */
    uint16_t door_id;
    uint32_t version;
    uint8_t  key[KR_LEN];
} slot;

static SemaphoreHandle_t slot_lock;
static SemaphoreHandle_t fetch_lock;

/* --------NVS (mỗi Door một khóa "kr_XXXX")-------- */
static void nvs_name(uint16_t door_id, char name[12])
{
    snprintf(name, 12, "kr_%04X", (unsigned)door_id);
}

static void nvs_save(uint16_t door_id, uint32_t version, const uint8_t key[KR_LEN])
{
    uint8_t rec[KR_REC_LEN];
    char name[12];
    nvs_handle_t h;

    nvs_name(door_id, name);
    protocol_write_u32_le(&rec[0], version);
    memcpy(&rec[4], key, KR_LEN);
    if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h) == ESP_OK) {
        if (nvs_set_blob(h, name, rec, sizeof(rec)) != ESP_OK || nvs_commit(h) != ESP_OK) {
            ESP_LOGW(TAG, "Luu Kr cua Door 0x%04X vao NVS that bai", (unsigned)door_id);
        }
        nvs_close(h);
    } else {
        ESP_LOGW(TAG, "Khong mo duoc NVS de luu Kr");
    }
    mbedtls_platform_zeroize(rec, sizeof(rec));
}

static bool nvs_load(uint16_t door_id, uint32_t *version, uint8_t key[KR_LEN])
{
    uint8_t rec[KR_REC_LEN];
    size_t len = sizeof(rec);
    char name[12];
    nvs_handle_t h;
    bool ok = false;

    nvs_name(door_id, name);
    if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    if (nvs_get_blob(h, name, rec, &len) == ESP_OK && len == sizeof(rec)) {
        *version = protocol_read_u32_le(&rec[0]);
        memcpy(key, &rec[4], KR_LEN);
        ok = (*version != 0U);
    }
    nvs_close(h);
    mbedtls_platform_zeroize(rec, sizeof(rec));
    return ok;
}

/* Đưa Kr của door_id vào slot (từ RAM hoặc NVS). Gọi khi đã giữ slot_lock. */
static bool slot_select_locked(uint16_t door_id)
{
    uint32_t version;
    uint8_t key[KR_LEN];

    if (slot.valid && slot.door_id == door_id) {
        return true;
    }
    if (!nvs_load(door_id, &version, key)) {
        return false;
    }
    slot.valid = true;
    slot.dirty = false;
    slot.door_id = door_id;
    slot.version = version;
    memcpy(slot.key, key, KR_LEN);
    mbedtls_platform_zeroize(key, sizeof(key));
    return true;
}

/* --------API trạng thái-------- */
int kr_client_init(void)
{
    if (slot_lock == NULL) {
        slot_lock = xSemaphoreCreateMutex();
    }
    if (fetch_lock == NULL) {
        fetch_lock = xSemaphoreCreateMutex();
    }
    if (slot_lock == NULL || fetch_lock == NULL) {
        return -1;
    }
    memset(&slot, 0, sizeof(slot));
    return 0;
}

int kr_client_get_key(uint16_t door_id, uint8_t out[KR_LEN])
{
    int rc = -1;

    if (slot_lock == NULL) {
        return -1;
    }
    xSemaphoreTake(slot_lock, portMAX_DELAY);
    if (slot_select_locked(door_id)) {
        memcpy(out, slot.key, KR_LEN);
        rc = 0;
    }
    xSemaphoreGive(slot_lock);
    return rc;
}

uint32_t kr_client_version(uint16_t door_id)
{
    uint32_t v = 0U;

    if (slot_lock == NULL) {
        return 0U;
    }
    xSemaphoreTake(slot_lock, portMAX_DELAY);
    if (slot_select_locked(door_id)) {
        v = slot.version;
    }
    xSemaphoreGive(slot_lock);
    return v;
}

void kr_client_commit(uint16_t door_id)
{
    if (slot_lock == NULL) {
        return;
    }
    xSemaphoreTake(slot_lock, portMAX_DELAY);
    if (slot.valid && slot.dirty && slot.door_id == door_id) {
        nvs_save(slot.door_id, slot.version, slot.key);
        slot.dirty = false;
        ESP_LOGI(TAG, "Da luu Kr cua Door 0x%04X (version=%lu) vao NVS",
                 (unsigned)door_id, (unsigned long)slot.version);
    }
    xSemaphoreGive(slot_lock);
}

/* --------Wi-Fi-------- */
static EventGroupHandle_t   wifi_events;
static volatile bool        wifi_active;
static int                  wifi_retry;
static bool                 wifi_inited;

static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    (void)data;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        if (wifi_active && wifi_retry < (int)ROBOT_WIFI_MAX_RETRY) {
            wifi_retry++;
            esp_wifi_connect();
        } else {
            xEventGroupSetBits(wifi_events, WIFI_FAIL_BIT);
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        wifi_retry = 0;
        xEventGroupSetBits(wifi_events, WIFI_CONNECTED_BIT);
    }
}

static int wifi_init_once(void)
{
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_err_t err;

    if (wifi_inited) {
        return 0;
    }
    wifi_events = xEventGroupCreate();
    if (wifi_events == NULL) {
        return -1;
    }
    if (esp_netif_init() != ESP_OK) {
        return -1;
    }
    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {   /* INVALID_STATE: đã có */
        return -1;
    }
    if (esp_netif_create_default_wifi_sta() == NULL) {
        return -1;
    }
    if (esp_wifi_init(&cfg) != ESP_OK ||
        esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event_handler, NULL) != ESP_OK ||
        esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_event_handler, NULL) != ESP_OK ||
        esp_wifi_set_storage(WIFI_STORAGE_RAM) != ESP_OK ||
        esp_wifi_set_mode(WIFI_MODE_STA) != ESP_OK) {
        return -1;
    }
    wifi_inited = true;
    return 0;
}

static int wifi_connect(void)
{
    wifi_config_t cfg;
    EventBits_t bits;

    if (wifi_init_once() != 0) {
        ESP_LOGE(TAG, "Khoi tao Wi-Fi that bai");
        return KR_ERR_WIFI;
    }
    memset(&cfg, 0, sizeof(cfg));
    strlcpy((char *)cfg.sta.ssid, ROBOT_WIFI_SSID, sizeof(cfg.sta.ssid));
    strlcpy((char *)cfg.sta.password, ROBOT_WIFI_PASSWORD, sizeof(cfg.sta.password));
    cfg.sta.threshold.authmode = (ROBOT_WIFI_PASSWORD[0] != '\0') ? WIFI_AUTH_WPA2_PSK
                                                                   : WIFI_AUTH_OPEN;
    cfg.sta.pmf_cfg.capable = true;

    xEventGroupClearBits(wifi_events, WIFI_CONNECTED_BIT | WIFI_FAIL_BIT);
    wifi_retry = 0;
    wifi_active = true;
    if (esp_wifi_set_config(WIFI_IF_STA, &cfg) != ESP_OK || esp_wifi_start() != ESP_OK) {
        wifi_active = false;
        mbedtls_platform_zeroize(&cfg, sizeof(cfg));
        return KR_ERR_WIFI;
    }
    mbedtls_platform_zeroize(&cfg, sizeof(cfg));
    bits = xEventGroupWaitBits(wifi_events, WIFI_CONNECTED_BIT | WIFI_FAIL_BIT, pdFALSE,
                               pdFALSE, pdMS_TO_TICKS(ROBOT_WIFI_CONNECT_TIMEOUT_MS));
    if (!(bits & WIFI_CONNECTED_BIT)) {
        ESP_LOGE(TAG, "Khong ket noi duoc Wi-Fi '%s'", ROBOT_WIFI_SSID);
        wifi_active = false;
        esp_wifi_stop();
        return KR_ERR_WIFI;
    }
    ESP_LOGI(TAG, "Da vao Wi-Fi");
    return KR_OK;
}

static void wifi_disconnect(void)
{
    wifi_active = false;                    /* trước khi ngắt để handler không kết nối lại */
    esp_wifi_disconnect();
    esp_wifi_stop();
}

/* --------HTTP-------- */
static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool hex_to_key(const char *hex, uint8_t out[KR_LEN])
{
    if (hex == NULL || strlen(hex) != 2U * KR_LEN) {
        return false;
    }
    for (size_t i = 0; i < KR_LEN; ++i) {
        int hi = hex_val(hex[2U * i]);
        int lo = hex_val(hex[2U * i + 1U]);

        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

/* Phân tích phản hồi 200; kiểm tra robot_id/door_id khớp yêu cầu. */
static int parse_reply(const char *json, uint16_t door_id, uint32_t *version, uint8_t key[KR_LEN])
{
    char door_name[16];
    cJSON *root = cJSON_Parse(json);
    const cJSON *j_robot, *j_door, *j_ver, *j_kr;
    int rc = KR_ERR_FORMAT;

    if (root == NULL) {
        return KR_ERR_FORMAT;
    }
    snprintf(door_name, sizeof(door_name), "DOOR_%03u", (unsigned)door_id);

    j_robot = cJSON_GetObjectItemCaseSensitive(root, "robot_id");
    j_door  = cJSON_GetObjectItemCaseSensitive(root, "door_id");
    j_ver   = cJSON_GetObjectItemCaseSensitive(root, "kd_version");
    j_kr    = cJSON_GetObjectItemCaseSensitive(root, "kr");

    if (cJSON_IsNumber(j_robot) && (uint32_t)j_robot->valuedouble == (uint32_t)ROBOT_ID &&
        cJSON_IsString(j_door) && strcmp(j_door->valuestring, door_name) == 0 &&
        cJSON_IsNumber(j_ver) && j_ver->valuedouble >= 1.0 &&
        j_ver->valuedouble <= 4294967295.0 &&
        cJSON_IsString(j_kr) && hex_to_key(j_kr->valuestring, key)) {
        *version = (uint32_t)j_ver->valuedouble;
        rc = KR_OK;
    }
    cJSON_Delete(root);
    return rc;
}

static int http_request(uint16_t door_id, uint32_t *version, uint8_t key[KR_LEN])
{
    char url[160];
    char auth[160];
    char body[64];
    char *resp = NULL;
    esp_http_client_handle_t client = NULL;
    int body_len, total = 0, status, rc = KR_ERR_NET;

    snprintf(url, sizeof(url), "%s/api/robots/door-key", ROBOT_SERVER_URL);
    snprintf(auth, sizeof(auth), "Bearer %s", ROBOT_API_TOKEN);
    body_len = snprintf(body, sizeof(body), "{\"robot_id\":%u,\"door_id\":\"DOOR_%03u\"}",
                        (unsigned)ROBOT_ID, (unsigned)door_id);

    const esp_http_client_config_t cfg = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .timeout_ms = (int)ROBOT_SERVER_TIMEOUT_MS,
        .crt_bundle_attach = esp_crt_bundle_attach,     /* kiểm tra chứng chỉ server */
    };

    resp = calloc(1, RESP_MAX);
    client = esp_http_client_init(&cfg);
    if (resp == NULL || client == NULL) {
        goto done;
    }
    esp_http_client_set_header(client, "Content-Type", "application/json");
    esp_http_client_set_header(client, "Authorization", auth);

    if (esp_http_client_open(client, body_len) != ESP_OK ||
        esp_http_client_write(client, body, body_len) != body_len) {
        ESP_LOGE(TAG, "Khong gui duoc yeu cau toi server");
        goto done;
    }
    if (esp_http_client_fetch_headers(client) < 0) {
        ESP_LOGE(TAG, "Khong nhan duoc phan hoi tu server");
        goto done;
    }
    status = esp_http_client_get_status_code(client);

    for (;;) {
        int n = esp_http_client_read(client, resp + total, (int)RESP_MAX - 1 - total);

        if (n <= 0) {
            break;
        }
        total += n;
        if (total >= (int)RESP_MAX - 1) {
            break;
        }
    }

    if (status == 401 || status == 403 || status == 404) {
        ESP_LOGE(TAG, "Server tu choi cap Kr (HTTP %d)", status);
        rc = KR_ERR_DENIED;
    } else if (status != 200) {
        ESP_LOGE(TAG, "Server tra HTTP %d", status);
        rc = KR_ERR_NET;
    } else {
        rc = parse_reply(resp, door_id, version, key);
        if (rc != KR_OK) {
            ESP_LOGE(TAG, "Phan hoi cua server sai dinh dang hoac khong khop");
        }
    }

done:
    if (client != NULL) {
        esp_http_client_cleanup(client);
    }
    if (resp != NULL) {
        mbedtls_platform_zeroize(resp, RESP_MAX);   /* phản hồi chứa Kr */
        free(resp);
    }
    mbedtls_platform_zeroize(auth, sizeof(auth));
    return rc;
}

/* --------Xin Kr-------- */
int kr_client_fetch(uint16_t door_id)
{
    uint8_t key[KR_LEN];
    uint32_t version = 0U;
    int rc;

    if (fetch_lock == NULL || door_id == 0U || xSemaphoreTake(fetch_lock, 0) != pdTRUE) {
        return KR_ERR_STATE;
    }

    rc = wifi_connect();
    if (rc == KR_OK) {
        for (unsigned attempt = 0; attempt <= ROBOT_SERVER_RETRIES; ++attempt) {
            rc = http_request(door_id, &version, key);
            /* Chỉ thử lại khi lỗi mạng; bị từ chối hay sai định dạng thì vô ích. */
            if (rc != KR_ERR_NET) {
                break;
            }
            vTaskDelay(pdMS_TO_TICKS(1000));
        }
        wifi_disconnect();
    }

    if (rc == KR_OK) {
        xSemaphoreTake(slot_lock, portMAX_DELAY);
        slot.valid = true;
        slot.dirty = true;                  /* ghi NVS sau khi xác thực thành công */
        slot.door_id = door_id;
        slot.version = version;
        memcpy(slot.key, key, KR_LEN);
        xSemaphoreGive(slot_lock);
        ESP_LOGI(TAG, "Da nhan Kr cua Door 0x%04X, version=%lu",
                 (unsigned)door_id, (unsigned long)version);
    } else {
        ESP_LOGE(TAG, "Xin Kr cua Door 0x%04X that bai; rc=%d", (unsigned)door_id, rc);
    }
    mbedtls_platform_zeroize(key, sizeof(key));
    xSemaphoreGive(fetch_lock);
    return rc;
}