set(srcs "main.c"
         "protocol.c"
         "door_control.c" 
         "door_state.c" 
         "auth_server.c"
         "door_task.c"
         "gatt_server.c" 
         "ble_server.c"
         "door_led.c")

idf_component_register(SRCS  "${srcs}"
                       INCLUDE_DIRS ".")
