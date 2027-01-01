idf_component_register(SRCS "main.c" "gw_wifi.c" "door_server.c" "event_log.c" "uplink.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES esp_wifi esp_event esp_netif esp_timer nvs_flash lwip mqtt)
