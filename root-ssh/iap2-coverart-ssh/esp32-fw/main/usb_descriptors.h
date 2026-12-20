/*
 * usb_descriptors.h — USB device descriptors for the spoofed iPod/iPhone.
 * VID 0x05ac (Apple), PID 0x12a8 (iPod), one vendor (iAP2) interface, 2 bulk EPs.
 */
#pragma once

#include <stdint.h>

/* endpoints: 1 OUT (host->device), 1 IN (device->host), 64-byte full-speed bulk */
#define IAP2_EP_OUT    0x01
#define IAP2_EP_IN     0x81
#define IAP2_EP_SIZE   64

/* full-speed, max packet size 64 on ep0 */
#define IAP2_EP0_SIZE  64

extern const uint8_t iap2_desc_device[];
extern const uint8_t iap2_desc_configuration[];
extern const char    *iap2_desc_strings[];
#define IAP2_DESC_STRING_COUNT 4
