idf_component_register(
    SRCS "main.c" "iap2.c" "usb_descriptors.c"
    INCLUDE_DIRS "."
    REQUIRES esp_tinyusb
)
