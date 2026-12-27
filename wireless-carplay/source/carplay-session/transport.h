#ifndef GR86_TRANSPORT_H
#define GR86_TRANSPORT_H

/* A14 iAP2TransportInit selector, independent of player-internal enums. */
enum {
    CP_IAP2_USB_HOST = 1,
    CP_IAP2_USB_DEVICE = 2,
    CP_IAP2_BLUETOOTH = 4,
    CP_IAP2_OVER_CARPLAY = 5
};

#endif
