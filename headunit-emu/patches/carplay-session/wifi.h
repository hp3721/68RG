#ifndef GR86_CARPLAY_WIFI_H
#define GR86_CARPLAY_WIFI_H

#include "phone.h"
#include <stddef.h>

/* These inputs describe the head unit's own WPA2 access point. The owner
 * supplies an atomic snapshot after its AP and IP services are operational.
 * A restart or change of settings requires a new nonzero generation. */
typedef struct {
    uint64_t generation;
    uint8_t channel;
    char ssid[33];
    char passphrase[64];
} cp_wifi_ap;

/* Build one stock A14 5703 frame without sending it. The caller owns the
 * buffer and must clear it after use, including on failure. */
enum { CP_WIFI_FRAME_MAX=121 };
bool cp_wifi_encode_ap(const cp_wifi_ap *ap,uint8_t *buffer,size_t capacity,
                       size_t *length);

/* Deliver on the same identified, authenticated phone link only. Borrow the
 * buffer for this synchronous call and never log it. Return true only on
 * successful dispatch. All calls run serially outside parser callbacks. */
typedef bool (*cp_wifi_write)(void *user, const cp_phone *phone,
                              const uint8_t *bytes, size_t length);

/* Deliver AP readiness for this attempt. Pass zero for AP loss. The radio
 * owner must supply the original token and peer on all notifications. */
cp_action cp_wifi_ready(cp_phone *phone, uint64_t token, uint64_t peer,
                        uint64_t generation);

/* Consume a queued CP_REPLY_WIFI. Fetch current settings just before use.
 * Missing or changed settings abort the attempt. The caller owns and clears
 * the snapshot. An unbound or already consumed action is ignored. */
cp_action cp_wifi_dispatch(cp_phone *phone, uint64_t token, uint64_t peer,
                           const cp_wifi_ap *ap, cp_wifi_write write, void *user);
#endif
