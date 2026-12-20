/*
 * tusb_config.h — TinyUSB configuration for the ESP32-S3 vendor (iAP2) device.
 */
#pragma once

#define CFG_TUSB_MCU              OPT_MCU_ESP32S3
#define CFG_TUSB_RHPORT0_MODE     OPT_MODE_DEVICE

#define CFG_TUD_ENABLED           1

/* vendor class */
#define CFG_TUD_VENDOR            1

/* endpoint 0 size */
#define CFG_TUD_ENDPOINT0_SIZE    64

/* vendor fifo sizes (bytes) */
#define CFG_TUD_VENDOR_RX_BUFSIZE 512
#define CFG_TUD_VENDOR_TX_BUFSIZE 512

#define CFG_TUSB_MEM_SECTION
#define CFG_TUSB_MEM_ALIGN        __attribute__((aligned(4)))
