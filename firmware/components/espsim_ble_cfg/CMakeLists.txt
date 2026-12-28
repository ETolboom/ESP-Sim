idf_component_register(
    INCLUDE_DIRS "include"
    REQUIRES bt nvs_flash esp_wifi esp_netif esp_event esp_http_server esp_timer lwip app_update bootloader_support esp_driver_i2c esp_driver_usb_serial_jtag esp_app_format
)

# NimBLE runs one security procedure at a time by default (BLE_SM_MAX_PROCS 1,
# no Kconfig option): allow one per link so pump and CGM can encrypt together.
idf_build_set_property(COMPILE_DEFINITIONS "MYNEWT_VAL_BLE_SM_MAX_PROCS=4" APPEND)
