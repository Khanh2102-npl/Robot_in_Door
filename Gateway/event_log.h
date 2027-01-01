/* Hàng đợi sự kiện trong flash (phân vùng NVS "evlog"): vào cuối, ra đầu. */
#ifndef H_EVENT_LOG_
#define H_EVENT_LOG_

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"
#include "gw_link.h"

typedef struct {
    uint32_t time;                  /* Unix time; 0 = Gateway chưa có giờ */
    uint16_t door_id;
    uint8_t  event[GW_EVENT_LEN];   /* nguyên payload GW_MSG_EVENT */
} event_rec_t;

esp_err_t event_log_init(void);
int  event_log_append(uint16_t door_id, const uint8_t event[GW_EVENT_LEN]);  /* 0 = đã ghi */
bool event_log_peek(uint32_t *seq, event_rec_t *out);   /* bản ghi cũ nhất */
void event_log_pop(uint32_t seq);                       /* chỉ xóa nếu seq là cũ nhất */

#endif
