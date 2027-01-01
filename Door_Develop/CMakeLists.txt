set(srcs "main.c"
         "protocol.c"
         "door_control.c"
         "door_state.c"
         "auth_server.c"
         "door_task.c"
         "gateway_link.c"
         "gatt_server.c"
         "ble_server.c"
         "door_led.c"
         "provision_store.c"
         "provision_kd.c"
         "provision_console.c")

idf_component_register(SRCS  "${srcs}"
                       INCLUDE_DIRS ".")