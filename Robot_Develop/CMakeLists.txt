set(srcs "main.c"
         "gatt_client.c"
         "ble_client.c"
         "auth_client.c"
         "robot_state.c"
         "protocol.c"
         "kr_client.c")

idf_component_register(SRCS "${srcs}"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES json
                                     esp_wifi
                                     esp_netif
                                     esp_event
                                     esp_http_client
                                     esp-tls
                                     mbedtls
                                     nvs_flash
                                     bt
                                     esp_timer)