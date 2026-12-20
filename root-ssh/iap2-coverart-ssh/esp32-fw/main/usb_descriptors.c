/*
 * usb_descriptors.c — USB descriptors (Apple iPod, iAP2 vendor interface).
 *
 * Uses a raw byte array for the configuration descriptor so the iAP2 interface
 * can carry Apple's vendor subclass (0xF0) — not possible with TUD_VENDOR_DESCRIPTOR.
 * Class 0xFF routes it to TinyUSB's vendor driver (tud_vendor_*).
 */
#include "usb_descriptors.h"
#include "tusb.h"

/* Device descriptor */
const uint8_t iap2_desc_device[] = {
    18,                 /* bLength */
    TUSB_DESC_DEVICE,   /* bDescriptorType */
    0x00, 0x02,         /* bcdUSB 2.0 */
    0x00,               /* bDeviceClass */
    0x00,               /* bDeviceSubClass */
    0x00,               /* bDeviceProtocol */
    IAP2_EP0_SIZE,      /* bMaxPacketSize0 */
    0xAC, 0x05,         /* idVendor = 0x05ac (Apple) */
    0xA8, 0x12,         /* idProduct = 0x12a8 (iPod) */
    0x00, 0x01,         /* bcdDevice 1.0 */
    1,                  /* iManufacturer */
    2,                  /* iProduct */
    3,                  /* iSerialNumber */
    1,                  /* bNumConfigurations */
};

/*
 * Configuration descriptor (raw bytes).
 *   wTotalLength = 9 (config) + 9 (interface) + 7 (ep OUT) + 7 (ep IN) = 32
 */
const uint8_t iap2_desc_configuration[] = {
    /* --- configuration descriptor --- */
    9, TUSB_DESC_CONFIGURATION,
    0x20, 0x00,         /* wTotalLength = 32 */
    1,                  /* bNumInterfaces */
    1,                  /* bConfigurationValue */
    0,                  /* iConfiguration */
    0x80,               /* bmAttributes: bus powered */
    100,                /* bMaxPower (2 mA units) = 200 mA */

    /* --- interface descriptor (iAP2) --- */
    9, TUSB_DESC_INTERFACE,
    0,                  /* bInterfaceNumber */
    0,                  /* bAlternateSetting */
    2,                  /* bNumEndpoints */
    0xFF,               /* bInterfaceClass = vendor specific */
    0xF0,               /* bInterfaceSubClass = Apple iAP2 */
    0x00,               /* bInterfaceProtocol */
    0,                  /* iInterface */

    /* --- endpoint OUT (host -> device), bulk --- */
    7, TUSB_DESC_ENDPOINT,
    IAP2_EP_OUT,        /* bEndpointAddress */
    TUSB_XFER_BULK,     /* bmAttributes */
    0x40, 0x00,         /* wMaxPacketSize = 64 */
    0,                  /* bInterval */

    /* --- endpoint IN (device -> host), bulk --- */
    7, TUSB_DESC_ENDPOINT,
    IAP2_EP_IN,
    TUSB_XFER_BULK,
    0x40, 0x00,
    0,
};

/* String descriptors (index 0 = language id) */
const char *iap2_desc_strings[] = {
    (const char[]){0x09, 0x04},              /* 0: English (US) */
    "Apple Inc.",                            /* 1: manufacturer */
    "iPod",                                  /* 2: product */
    "000000000000",                          /* 3: serial */
};
