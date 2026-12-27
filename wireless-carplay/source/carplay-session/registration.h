#ifndef GR86_CARPLAY_REGISTRATION_H
#define GR86_CARPLAY_REGISTRATION_H
#include "identification.h"

/* A14 registration owner supplies a snapshot for this Bluetooth discovery.
 * The owner must reserve the ID across all of its transports. Capability
 * flags are independent of pairing and do not grant permission to send
 * credentials. Pass NULL to retain factory behavior. */
typedef struct {
    uint16_t identifier;
    const char *name;
    bool ap_supported;
    bool callbacks_installed;
    bool wifi_reply_supported;
} cp_registration_options;

typedef enum {
    CP_REGISTRATION_UNSENT,
    CP_REGISTRATION_STOCK,
    CP_REGISTRATION_EXTENDED
} cp_registration_path;

/* A platform owner can supply its synchronous registration sender. Never
 * retain the temporary view or submit it more than once. */
typedef int (*cp_registration_sender)(const int *, const cp_registration *);
int cp_register_via(const int *, const cp_registration *, const cp_registration_options *,
                    cp_registration_path *, cp_registration_sender);

/* Call once at initial discovery with a valid original record. Returns the
 * original service result. Path reports the attempted send even on failure.
 * A nonzero result requires owner cleanup and must not be retried in place. */
int cp_register_accessory(const int *context, const cp_registration *stock,
                          const cp_registration_options *options, cp_registration_path *path);
#endif
