set(srcs "main.c"
         "gatt_client.c"
         "ble_client.c"
         "auth_client.c"
         "robot_state.c"
         "robot_store.c"
         "robot_provision_console.c"
         "robot_button.c"
         "protocol.c"
         "kr_crypto.c"
         "kr_client.c")

# CA tự ký của server (chỉ nhúng khi bật trong menuconfig, và file server_ca.pem phải có).
set(embed "")
if(CONFIG_ROBOT_SERVER_USE_CUSTOM_CA)
    set(embed "server_ca.pem")
endif()

idf_component_register(SRCS "${srcs}"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES json
                                     esp_wifi
                                     esp_netif
                                     esp_event
                                     esp_http_client
                                     esp-tls
                                     esp_timer
                                     mbedtls
                                     nvs_flash
                                     bt
                                     driver
                                     lwip
                       EMBED_TXTFILES ${embed})