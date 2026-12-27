#ifndef GR86_CONSENT_H
#define GR86_CONSENT_H
#include <stdint.h>
/* One worker. +1 grants this route, 0 waits, -1 declined, -2 unavailable. */
int gr86_consent_start(const uint8_t remote[6], uint64_t token, const char *usb);
/* Called before the factory processes a single connected USB device. */
void gr86_share_usb(const unsigned char *device);
/* Optional, verified 4E0E USB identifier on this exact selected route. */
void gr86_consent_bind(uint64_t token, const char id[41]);
/* NULL requests a Bluetooth-only refresh on approval. */
void gr86_consent_name(uint64_t token, const char name[128]);
void gr86_consent_cancel(uint64_t token);
int gr86_consent_displayed(uint64_t token);
int gr86_consent_result(uint64_t token);
int gr86_consent_fd(void);
#endif
