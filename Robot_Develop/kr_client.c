/*
 * Robot Kr client (xem kr_client.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kr_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cJSON.h"
#include "esp_crt_bundle.h"
#include "esp_event.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_sntp.h"
#include "esp_random.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

#include "kr_crypto.h"
#include "protocol.h"
#include "robot_config.h"
#include "robot_store.h"

#define TAG             "ROBOT_KR"
#define NVS_NAMESPACE   "robot_key"
#define KR_REC_LEN      (4U + KR_LEN)          /* version(4 LE) | Kr(32) */
#define RESP_MAX        512U

/* Giờ hệ thống trước mốc này (2024-01-01) coi như chưa đồng bộ (RTC mặc định 1970). */
#define MIN_VALID_EPOCH 1704067200LL

#define WIFI_CONNECTED_BIT  BIT0
#define WIFI_FAIL_BIT       BIT1

#if ROBOT_SERVER_USE_CUSTOM_CA
/* server_ca.pem được nhúng vào firmware (EMBED_TXTFILES trong CMakeLists.txt). */
extern const char server_ca_pem_start[] asm("_binary_server_ca_pem_start");
#endif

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

/* --------Giờ (SNTP)-------- */
/* Server từ chối request lệch giờ quá REQUEST_SKEW_SECONDS (mặc định 60 giây), nên Robot
 * phải có giờ đúng. RTC mất giờ khi mất điện, nên mỗi lần khởi động đồng bộ lại một lần. */
static int ensure_time(void)
{
    esp_sntp_config_t cfg = ESP_NETIF_SNTP_DEFAULT_CONFIG(ROBOT_NTP_SERVER);
    esp_err_t err;

    if ((long long)time(NULL) > MIN_VALID_EPOCH) {
        return KR_OK;
    }
    ESP_LOGI(TAG, "Dong bo gio tu %s...", ROBOT_NTP_SERVER);
    if (esp_netif_sntp_init(&cfg) != ESP_OK) {
        return KR_ERR_TIME;
    }
    err = esp_netif_sntp_sync_wait(pdMS_TO_TICKS(ROBOT_NTP_TIMEOUT_MS));
    esp_netif_sntp_deinit();
    if (err != ESP_OK || (long long)time(NULL) <= MIN_VALID_EPOCH) {
        ESP_LOGE(TAG, "Khong dong bo duoc gio (err=%d)", (int)err);
        return KR_ERR_TIME;
    }
    return KR_OK;
}

/* --------HTTP-------- */
static void hex_lower(const uint8_t *in, size_t len, char *out)
{
    static const char HEX[] = "0123456789abcdef";

    for (size_t i = 0; i < len; ++i) {
        out[2U * i] = HEX[in[i] >> 4];
        out[2U * i + 1U] = HEX[in[i] & 0x0FU];
    }
    out[2U * len] = '\0';
}

/* Phân tích phản hồi 200: kiểm tra id khớp, rồi MỞ gói Kr bằng Ka. */
static int parse_reply(const char *json, uint16_t robot_id, uint16_t door_id,
                       const uint8_t ka[KR_LEN], uint32_t *version, uint8_t key[KR_LEN])
{
    char robot_name[16];
    char door_name[16];
    uint8_t pkg[KR_PKG_LEN + 4U];
    size_t pkg_len = 0U;
    uint32_t pkg_version = 0U;
    cJSON *root = cJSON_Parse(json);
    const cJSON *j_robot, *j_door, *j_ver, *j_wrapped;
    int rc = KR_ERR_FORMAT;

    if (root == NULL) {
        return KR_ERR_FORMAT;
    }
    snprintf(robot_name, sizeof(robot_name), "ROBOT_%03u", (unsigned)robot_id);
    snprintf(door_name, sizeof(door_name), "DOOR_%03u", (unsigned)door_id);

    j_robot   = cJSON_GetObjectItemCaseSensitive(root, "robot_id");
    j_door    = cJSON_GetObjectItemCaseSensitive(root, "door_id");
    j_ver     = cJSON_GetObjectItemCaseSensitive(root, "kd_version");
    j_wrapped = cJSON_GetObjectItemCaseSensitive(root, "wrapped_kr");

    if (cJSON_IsString(j_robot) && strcmp(j_robot->valuestring, robot_name) == 0 &&
        cJSON_IsString(j_door) && strcmp(j_door->valuestring, door_name) == 0 &&
        cJSON_IsNumber(j_ver) && j_ver->valuedouble >= 1.0 &&
        j_ver->valuedouble <= 4294967295.0 &&
        cJSON_IsString(j_wrapped) &&
        kr_base64_decode(j_wrapped->valuestring, pkg, sizeof(pkg), &pkg_len) == 0) {
        if (kr_unwrap_package(ka, pkg, pkg_len, robot_id, door_id, &pkg_version, key) ==
            KR_CRYPTO_OK && pkg_version == (uint32_t)j_ver->valuedouble) {
            *version = pkg_version;
            rc = KR_OK;
        } else {
            ESP_LOGE(TAG, "Khong mo duoc goi Kr (sai Ka, goi hong, hoac sai Robot/Door)");
        }
    }
    cJSON_Delete(root);
    mbedtls_platform_zeroize(pkg, sizeof(pkg));
    return rc;
}

/* Một lần gọi server. Mỗi lần gọi dùng timestamp và nonce MỚI (server chống phát lại). */
static int http_request(uint16_t door_id, uint32_t *version, uint8_t key[KR_LEN])
{
    uint16_t robot_id = 0U;
    uint8_t ka[KR_LEN];
    uint8_t rnd[16];
    char path[64];
    char url[200];
    char ts[24];
    char nonce[33];
    char sig[KR_SIG_HEX_LEN + 1U];
    char *resp = NULL;
    esp_http_client_handle_t client = NULL;
    int total = 0, status, rc = KR_ERR_NET;

#if ROBOT_SERVER_USE_CUSTOM_CA
    const esp_http_client_config_t cfg = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .timeout_ms = (int)ROBOT_SERVER_TIMEOUT_MS,
        .cert_pem = server_ca_pem_start,
    };
#else
    const esp_http_client_config_t cfg = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .timeout_ms = (int)ROBOT_SERVER_TIMEOUT_MS,
        .crt_bundle_attach = esp_crt_bundle_attach,     /* chỉ dùng khi URL là https:// */
    };
#endif

    if (robot_store_get_identity(&robot_id, NULL, ka) != RSTORE_OK) {
        ESP_LOGE(TAG, "Robot chua nap danh tinh (chay provision-robot)");
        return KR_ERR_NOID;
    }

    snprintf(path, sizeof(path), "/api/robots/ROBOT_%03u/doors/DOOR_%03u/key",
             (unsigned)robot_id, (unsigned)door_id);
    snprintf(url, sizeof(url), "%s%s", ROBOT_SERVER_URL, path);
    snprintf(ts, sizeof(ts), "%lld", (long long)time(NULL));
    esp_fill_random(rnd, sizeof(rnd));
    hex_lower(rnd, sizeof(rnd), nonce);
    if (kr_make_signature(ka, "POST", path, ts, nonce, NULL, 0U, sig) != KR_CRYPTO_OK) {
        rc = KR_ERR_FORMAT;
        goto done;
    }

    resp = calloc(1, RESP_MAX);
    client = esp_http_client_init(&cfg);
    if (resp == NULL || client == NULL) {
        goto done;
    }
    esp_http_client_set_header(client, "X-Timestamp", ts);
    esp_http_client_set_header(client, "X-Nonce", nonce);
    esp_http_client_set_header(client, "X-Signature", sig);

    if (esp_http_client_open(client, 0) != ESP_OK) {        /* POST không có thân */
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

    switch (status) {
    case 200:
        rc = parse_reply(resp, robot_id, door_id, ka, version, key);
        break;
    case 401:
        ESP_LOGE(TAG, "Server tu choi chu ky (HTTP 401): Ka sai, gio Robot lech, hoac Robot bi thu hoi");
        rc = KR_ERR_UNAUTH;
        break;
    case 403:
        ESP_LOGE(TAG, "Robot chua duoc cap quyen voi Door nay (HTTP 403)");
        rc = KR_ERR_DENIED;
        break;
    case 409:
        ESP_LOGE(TAG, "Door chua co Kd duoc xac nhan tren server (HTTP 409)");
        rc = KR_ERR_NO_KD;
        break;
    default:
        ESP_LOGE(TAG, "Server tra HTTP %d", status);
        /* 5xx coi là lỗi tạm thời (thử lại); 4xx khác là yêu cầu sai, thử lại cũng vô ích. */
        rc = (status >= 500) ? KR_ERR_NET : KR_ERR_FORMAT;
        break;
    }

done:
    if (client != NULL) {
        esp_http_client_cleanup(client);
    }
    if (resp != NULL) {
        mbedtls_platform_zeroize(resp, RESP_MAX);   /* phản hồi chứa gói Kr */
        free(resp);
    }
    mbedtls_platform_zeroize(ka, sizeof(ka));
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
        rc = ensure_time();
        if (rc == KR_OK) {
            for (unsigned attempt = 0; attempt <= ROBOT_SERVER_RETRIES; ++attempt) {
                rc = http_request(door_id, &version, key);
                /* Chỉ thử lại khi lỗi mạng; bị từ chối hay sai định dạng thì vô ích. */
                if (rc != KR_ERR_NET) {
                    break;
                }
                vTaskDelay(pdMS_TO_TICKS(1000));
            }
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