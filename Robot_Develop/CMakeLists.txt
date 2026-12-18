set(srcs "main.c"
         "gatt_client.c"
         "ble_client.c"
         "auth_client.c"
         "robot_state.c"
         "protocol.c"
         "robot_provision_console.c" 
         "robot_store.c" )

idf_component_register(SRCS "${srcs}"
                       INCLUDE_DIRS ".")
