#ifndef GR86_IDENTIFICATION_H
#define GR86_IDENTIFICATION_H

#include "transport.h"
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* A14 interface library's in-memory accessory description, x86-64 only.
 * Preserve all existing components and ownership. The transport identifier
 * must be reserved by the accessory owner, unique among its transports.
 * This component describes capabilities, never identity or authentication. */
typedef struct {
    const void *values;
    uint16_t count;
} cp_id_field;

typedef struct {
    cp_id_field identifier, name, carplay, iap2;
} cp_wireless_component;

typedef struct {
    uint8_t preceding[0x118];
    cp_id_field wireless;
    uint8_t following[0x18];
} cp_accessory;

/* A non-owning view for a synchronous, read-only identification consumer.
 * Neither the view nor any of its pointers can be retained or freed by it.
 * Invoke only for a Bluetooth setup on a wireless-capable platform. */
typedef bool (*cp_inspect_accessory)(const cp_accessory *view, void *user);
bool cp_with_wireless_transport(const cp_accessory *stock, uint16_t identifier, const char *name,
                                cp_inspect_accessory consume, void *user);

/* Only the prefix consumed by A14 iAP2ServiceDeviceDiscovered. The owner
 * must supply a valid, initialized Bluetooth registration and confirm AP
 * capability. The consumer must finish synchronously, including any sends.
 * A failed consumer may have sent some records. Never retry it in place. */
typedef struct {
    uint8_t device[0x110];
    const void *configuration;
    const cp_accessory *accessory;
} cp_registration;
typedef bool (*cp_consume_registration)(const cp_registration *, void *);
/* Synchronous, borrowed view for the iAP2 link over an established
 * CarPlay session. Requires a complete player configuration (0x90 bytes).
 * Do not persist pointer fields. Use the phone owner guard for dispatch. */
bool cp_with_carplay_link(const cp_registration *source, size_t configuration_size,
                          cp_consume_registration consume, void *user);
bool cp_with_bluetooth_registration(const cp_registration *stock, uint16_t identifier,
                                    const char *name, cp_consume_registration consume, void *user);

/* Explicit opt-in only when the owner provides the setup callbacks and the
 * Wi-Fi reply path. This only describes support. It cannot subscribe a client.
 * As above, the consumer may not retain or free the borrowed view. */
bool cp_with_setup_messages(const cp_accessory *stock, cp_inspect_accessory consume, void *user);
/* Service IPC only. The A14 sender serializes the modern component even
 * when the player also supplies its legacy field. Do not call a direct
 * identification generator on the resulting view.
 * Single synchronous registration for a Bluetooth owner that implements
 * the three incoming setup callbacks and Wi-Fi reply. Existing IDs retain
 * their order. Failure before consumption sends nothing. */
bool cp_with_wireless_setup(const cp_registration *stock, uint16_t identifier, const char *name,
                            cp_consume_registration consume, void *user);
#endif
