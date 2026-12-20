#ifndef GR86_CARPLAY_OWNER_CAPABILITY_H
#define GR86_CARPLAY_OWNER_CAPABILITY_H

#include <stdbool.h>
#include <stdint.h>
#include "../carplay-session/registration.h"

/* Boot-time capability, not a live AP state or permission to send 5703.
 * A platform provider must reserve wireless_id against its other transports.
 * The default weak provider in owner_capability.c returns false. */
typedef struct {
    bool ap_start_available;
    bool callbacks_installed;
    bool wifi_reply_available;
    uint16_t wireless_id;
} gr86_registration_readiness;

bool gr86_read_registration_readiness(gr86_registration_readiness *out);
bool gr86_owner_registration(const cp_registration *record,
                             cp_registration_options *offer);

#endif
