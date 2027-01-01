#ifndef H_UPLINK_
#define H_UPLINK_

/* MQTT tới server: gửi lần lượt sự kiện trong event_log, chỉ xóa khi server ACK. */
int uplink_start(void);

#endif
