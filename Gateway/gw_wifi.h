#ifndef H_GW_WIFI_
#define H_GW_WIFI_

/* Phát AP cho các Door; nối router (STA) nếu có cấu hình SSID. Không chặn.
 * Gọi sau nvs_flash_init(). */
void gw_wifi_start(void);

#endif /* H_GW_WIFI_ */
