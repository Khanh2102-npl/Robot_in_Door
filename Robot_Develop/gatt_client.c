/*
 * Robot GATT client (xem gatt_client.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gatt_client.h"

#include <string.h>

#include "esp_log.h"
#include "os/os_mbuf.h"
#include "esp_central.h"        /* peer_* (nimble_central_utils) */

#include "robot_config.h"

#define TAG "ROBOT_GATTC"

#define MAX_PACKET_LEN      48U

/* UUID 128-bit: phải trùng từng byte với gatt_server.c của Door Node. */
static const ble_uuid128_t door_service_uuid = BLE_UUID128_INIT(
    0x01, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);
static const ble_uuid128_t door_info_uuid = BLE_UUID128_INIT(
    0x02, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);
static const ble_uuid128_t auth_challenge_uuid = BLE_UUID128_INIT(
    0x03, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);
static const ble_uuid128_t auth_response_uuid = BLE_UUID128_INIT(
    0x04, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);
static const ble_uuid128_t command_uuid = BLE_UUID128_INIT(
    0x05, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);
static const ble_uuid128_t response_uuid = BLE_UUID128_INIT(
    0x06, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);
static const ble_uuid128_t door_status_uuid = BLE_UUID128_INIT(
    0x07, 0x00, 0x10, 0x7a, 0x6b, 0x2d, 0x4e, 0x91,
    0xa8, 0x42, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01);

static gatt_client_listener_t listener;

/* Ngữ cảnh của thao tác nhiều bước (một kết nối, một thao tác tại một thời điểm). */
static struct {
    gatt_client_done_cb_t cb;
    void *arg;
} start_ctx;

static struct {
    gatt_client_done_cb_t cb;
    void *arg;
    uint8_t step;                       /* 0: CCCD Response, 1: CCCD Door Status */
} sub_ctx;

/* --------Helpers-------- */
static int map_status(const struct ble_gatt_error *error)
{
    if (error == NULL) {
        return BLE_HS_EUNKNOWN;
    }
    if (error->status == 0 || error->status == BLE_HS_EDONE) {
        return 0;
    }
    /* Mã ATT error của Door Node đã được NimBLE cộng sẵn 0x100 (BLE_HS_ERR_ATT_BASE). */
    return error->status;
}

static const struct peer_chr *find_chr(uint16_t conn_handle, const ble_uuid128_t *chr_uuid)
{
    const struct peer *peer = peer_find(conn_handle);

    if (peer == NULL) {
        return NULL;
    }
    return peer_chr_find_uuid(peer, &door_service_uuid.u, &chr_uuid->u);
}

static int chr_value_handle(uint16_t conn_handle, const ble_uuid128_t *chr_uuid, uint16_t *handle)
{
    const struct peer_chr *chr = find_chr(conn_handle, chr_uuid);

    if (chr == NULL) {
        return BLE_HS_ENOENT;
    }
    *handle = chr->chr.val_handle;
    return 0;
}

/* --------Khởi tạo-------- */
int gatt_client_init(void)
{
    int rc;

#if MYNEWT_VAL(BLE_INCL_SVC_DISCOVERY) || MYNEWT_VAL(BLE_GATT_CACHING_INCLUDE_SERVICES)
    rc = peer_init(MYNEWT_VAL(BLE_MAX_CONNECTIONS), 64, 64, 64, 64);
#else
    rc = peer_init(MYNEWT_VAL(BLE_MAX_CONNECTIONS), 64, 64, 64);
#endif
    if (rc != 0) {
        ESP_LOGE(TAG, "peer_init failed; rc=%d", rc);
    }
    return rc;
}

void gatt_client_set_listener(const gatt_client_listener_t *new_listener)
{
    if (new_listener == NULL) {
        memset(&listener, 0, sizeof(listener));
    } else {
        listener = *new_listener;
    }
}

const ble_uuid128_t *gatt_client_service_uuid(void)
{
    return &door_service_uuid;
}

/* --------Khám phá-------- */
static void start_finish(uint16_t conn_handle, int status)
{
    gatt_client_done_cb_t cb = start_ctx.cb;
    void *arg = start_ctx.arg;

    start_ctx.cb = NULL;
    if (cb != NULL) {
        cb(conn_handle, status, arg);
    }
}

static void on_disc_complete(const struct peer *peer, int status, void *arg)
{
    uint16_t conn = peer->conn_handle;
    uint16_t handle;
    const ble_uuid128_t *required[] = {
        &door_info_uuid, &auth_challenge_uuid, &auth_response_uuid,
        &command_uuid, &response_uuid, &door_status_uuid,
    };

    (void)arg;
    if (status != 0) {
        ESP_LOGE(TAG, "Service discovery failed; status=%d", status);
        start_finish(conn, status);
        return;
    }

    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i) {
        if (chr_value_handle(conn, required[i], &handle) != 0) {
            ESP_LOGE(TAG, "Door Service thieu characteristic #%u", (unsigned)i);
            start_finish(conn, BLE_HS_ENOENT);
            return;
        }
    }
    ESP_LOGI(TAG, "Door Service discovered, du 6 characteristic");
    start_finish(conn, 0);
}

static int on_mtu_exchanged(uint16_t conn_handle, const struct ble_gatt_error *error,
                            uint16_t mtu, void *arg)
{
    int rc;

    (void)arg;
    /* BLE_HS_EALREADY: MTU đã được trao đổi trước đó, vẫn dùng được. */
    if (error->status != 0 && error->status != BLE_HS_EALREADY) {
        ESP_LOGE(TAG, "MTU exchange failed; status=%d", error->status);
        start_finish(conn_handle, error->status);
        return 0;
    }

    mtu = ble_att_mtu(conn_handle);
    ESP_LOGI(TAG, "ATT MTU = %u", (unsigned)mtu);
    if (mtu < ROBOT_MIN_ATT_MTU) {
        ESP_LOGE(TAG, "MTU %u qua nho, can >= %u de ghi Auth Response",
                 (unsigned)mtu, (unsigned)ROBOT_MIN_ATT_MTU);
        start_finish(conn_handle, BLE_HS_EMSGSIZE);
        return 0;
    }

    rc = peer_disc_all(conn_handle, on_disc_complete, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "peer_disc_all failed; rc=%d", rc);
        start_finish(conn_handle, rc);
    }
    return 0;
}

int gatt_client_start(uint16_t conn_handle, gatt_client_done_cb_t cb, void *arg)
{
    int rc;

    start_ctx.cb = cb;
    start_ctx.arg = arg;

    rc = peer_add(conn_handle);
    if (rc != 0) {
        ESP_LOGE(TAG, "peer_add failed; rc=%d", rc);
        start_ctx.cb = NULL;
        return rc;
    }

    rc = ble_gattc_exchange_mtu(conn_handle, on_mtu_exchanged, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_gattc_exchange_mtu failed; rc=%d", rc);
        start_ctx.cb = NULL;
        peer_delete(conn_handle);
        return rc;
    }
    return 0;
}

void gatt_client_on_disconnect(uint16_t conn_handle)
{
    start_ctx.cb = NULL;
    sub_ctx.cb = NULL;
    peer_delete(conn_handle);
}

/* --------Đọc-------- */
typedef struct {
    gatt_client_read_cb_t cb;
    void *arg;
} read_ctx_t;

/* Mỗi thao tác đọc chỉ có một lần chạy tại một thời điểm trong luồng ble_client,
 * nên dùng ngữ cảnh tĩnh riêng cho từng loại để callback không cấp phát bộ nhớ. */
static read_ctx_t read_ctx_info, read_ctx_challenge, read_ctx_status;

static int on_read(uint16_t conn_handle, const struct ble_gatt_error *error,
                   struct ble_gatt_attr *attr, void *arg)
{
    read_ctx_t *ctx = arg;
    uint8_t buf[MAX_PACKET_LEN];
    uint16_t len = 0U;
    int status = map_status(error);

    if (ctx == NULL || ctx->cb == NULL) {
        return 0;
    }
    if (status == 0) {
        if (attr == NULL || attr->om == NULL ||
            ble_hs_mbuf_to_flat(attr->om, buf, sizeof(buf), &len) != 0) {
            status = BLE_HS_EBADDATA;
        }
    }
    {
        gatt_client_read_cb_t cb = ctx->cb;
        void *cb_arg = ctx->arg;
        ctx->cb = NULL;
        cb(conn_handle, status, buf, len, cb_arg);
    }
    return 0;
}

static int read_chr(uint16_t conn_handle, const ble_uuid128_t *uuid, read_ctx_t *ctx,
                    gatt_client_read_cb_t cb, void *arg)
{
    uint16_t handle;
    int rc = chr_value_handle(conn_handle, uuid, &handle);

    if (rc != 0) {
        return rc;
    }
    ctx->cb = cb;
    ctx->arg = arg;
    rc = ble_gattc_read(conn_handle, handle, on_read, ctx);
    if (rc != 0) {
        ctx->cb = NULL;
    }
    return rc;
}

int gatt_client_read_info(uint16_t conn_handle, gatt_client_read_cb_t cb, void *arg)
{
    return read_chr(conn_handle, &door_info_uuid, &read_ctx_info, cb, arg);
}

int gatt_client_read_challenge(uint16_t conn_handle, gatt_client_read_cb_t cb, void *arg)
{
    return read_chr(conn_handle, &auth_challenge_uuid, &read_ctx_challenge, cb, arg);
}

int gatt_client_read_status(uint16_t conn_handle, gatt_client_read_cb_t cb, void *arg)
{
    return read_chr(conn_handle, &door_status_uuid, &read_ctx_status, cb, arg);
}

/* --------Ghi-------- */
typedef struct {
    gatt_client_done_cb_t cb;
    void *arg;
} write_ctx_t;

static write_ctx_t write_ctx_auth, write_ctx_command;

static int on_write(uint16_t conn_handle, const struct ble_gatt_error *error,
                    struct ble_gatt_attr *attr, void *arg)
{
    write_ctx_t *ctx = arg;

    (void)attr;
    if (ctx != NULL && ctx->cb != NULL) {
        gatt_client_done_cb_t cb = ctx->cb;
        void *cb_arg = ctx->arg;
        ctx->cb = NULL;
        cb(conn_handle, map_status(error), cb_arg);
    }
    return 0;
}

static int write_chr(uint16_t conn_handle, const ble_uuid128_t *uuid, write_ctx_t *ctx,
                     const uint8_t *data, uint16_t len,
                     gatt_client_done_cb_t cb, void *arg)
{
    uint16_t handle;
    int rc;

    if (data == NULL || len == 0U) {
        return BLE_HS_EINVAL;
    }
    rc = chr_value_handle(conn_handle, uuid, &handle);
    if (rc != 0) {
        return rc;
    }
    /* Characteristic của Door Node chỉ hỗ trợ Write (có response). */
    ctx->cb = cb;
    ctx->arg = arg;
    rc = ble_gattc_write_flat(conn_handle, handle, data, len, on_write, ctx);
    if (rc != 0) {
        ctx->cb = NULL;
    }
    return rc;
}

int gatt_client_write_auth_response(uint16_t conn_handle, const uint8_t *data, uint16_t len,
                                    gatt_client_done_cb_t cb, void *arg)
{
    return write_chr(conn_handle, &auth_response_uuid, &write_ctx_auth, data, len, cb, arg);
}

int gatt_client_write_command(uint16_t conn_handle, const uint8_t *data, uint16_t len,
                              gatt_client_done_cb_t cb, void *arg)
{
    return write_chr(conn_handle, &command_uuid, &write_ctx_command, data, len, cb, arg);
}

/* --------Subscribe-------- */
static int subscribe_step(uint16_t conn_handle);

static void sub_finish(uint16_t conn_handle, int status)
{
    gatt_client_done_cb_t cb = sub_ctx.cb;
    void *arg = sub_ctx.arg;

    sub_ctx.cb = NULL;
    if (cb != NULL) {
        cb(conn_handle, status, arg);
    }
}

static int on_cccd_written(uint16_t conn_handle, const struct ble_gatt_error *error,
                           struct ble_gatt_attr *attr, void *arg)
{
    int status = map_status(error);

    (void)attr;
    (void)arg;
    if (status != 0) {
        ESP_LOGE(TAG, "Subscribe step %u failed; status=%d", (unsigned)sub_ctx.step, status);
        sub_finish(conn_handle, status);
        return 0;
    }
    sub_ctx.step++;
    if (sub_ctx.step >= 2U) {
        ESP_LOGI(TAG, "Da bat notify Response va Door Status");
        sub_finish(conn_handle, 0);
        return 0;
    }
    status = subscribe_step(conn_handle);
    if (status != 0) {
        sub_finish(conn_handle, status);
    }
    return 0;
}

static int subscribe_step(uint16_t conn_handle)
{
    const struct peer *peer = peer_find(conn_handle);
    const ble_uuid128_t *chr_uuid = (sub_ctx.step == 0U) ? &response_uuid : &door_status_uuid;
    const struct peer_dsc *dsc;
    uint8_t value[2] = { 0x01, 0x00 };          /* bật notify (không phải indicate) */

    if (peer == NULL) {
        return BLE_HS_ENOTCONN;
    }
    dsc = peer_dsc_find_uuid(peer, &door_service_uuid.u, &chr_uuid->u,
                             BLE_UUID16_DECLARE(BLE_GATT_DSC_CLT_CFG_UUID16));
    if (dsc == NULL) {
        ESP_LOGE(TAG, "Thieu CCCD cho characteristic buoc %u", (unsigned)sub_ctx.step);
        return BLE_HS_ENOENT;
    }
    return ble_gattc_write_flat(conn_handle, dsc->dsc.handle, value, sizeof(value),
                                on_cccd_written, NULL);
}

int gatt_client_subscribe(uint16_t conn_handle, gatt_client_done_cb_t cb, void *arg)
{
    int rc;

    sub_ctx.cb = cb;
    sub_ctx.arg = arg;
    sub_ctx.step = 0U;
    rc = subscribe_step(conn_handle);
    if (rc != 0) {
        sub_ctx.cb = NULL;
    }
    return rc;
}

/* --------Nhận notify-------- */
void gatt_client_on_notify(uint16_t conn_handle, uint16_t attr_handle, struct os_mbuf *om)
{
    uint8_t buf[MAX_PACKET_LEN];
    uint16_t len = 0U;
    uint16_t handle;

    if (om == NULL || OS_MBUF_PKTLEN(om) > sizeof(buf) ||
        ble_hs_mbuf_to_flat(om, buf, sizeof(buf), &len) != 0) {
        return;
    }

    if (chr_value_handle(conn_handle, &response_uuid, &handle) == 0 && handle == attr_handle) {
        door_response_t response;

        if (protocol_parse_response(buf, len, &response) != DOOR_ERR_NONE) {
            ESP_LOGW(TAG, "Response sai dinh dang (len=%u)", (unsigned)len);
            return;
        }
        if (listener.on_response != NULL) {
            listener.on_response(conn_handle, &response);
        }
        return;
    }

    if (chr_value_handle(conn_handle, &door_status_uuid, &handle) == 0 && handle == attr_handle) {
        door_status_t status;

        if (protocol_parse_status(buf, len, &status) != DOOR_ERR_NONE) {
            ESP_LOGW(TAG, "Door Status sai dinh dang (len=%u)", (unsigned)len);
            return;
        }
        if (listener.on_status != NULL) {
            listener.on_status(conn_handle, &status);
        }
    }
}
