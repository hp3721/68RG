#ifndef GR86_CARPLAY_PHONE_H
#define GR86_CARPLAY_PHONE_H

#include "broker.h"
#include "peer.h"
#include "identification.h"
#include <stddef.h>

/* A14 local iAP2 device callbacks. Each binding belongs to one identified
 * device and one setup attempt. Serialize dispatch on the broker thread.
 * Never reuse the binding or its storage before the event queue is drained. */
typedef enum { CP_STATUS_UNKNOWN, CP_STATUS_ENABLED, CP_STATUS_DISABLED } cp_status;
typedef cp_status (*cp_decode_status)(uint32_t value);
/* Public iAP2 availability mapping. Opt in for interoperability tests.
 * This does not convey native consent or confirm phone identity. */
cp_status cp_decode_availability(uint32_t value);
typedef void (*cp_emit_action)(void *user, uint64_t token, uint64_t peer, cp_action action);

typedef struct {
    cp_session *session;
    uint64_t token, peer;
    cp_decode_status decode;
    cp_emit_action enqueue;
    void *user;
} cp_attempt;

typedef struct {
    void *device;
    cp_broker *broker;
    cp_attempt attempt;
    uint64_t ap_generation, route_generation, receiver_id;
    uint32_t local_id, ap_index;
    bool subscribed, detached, link_claimed;
    cp_pairing pairing;
    bool bt_confirmed, request_deferred, control_pending, control_done;
} cp_phone;
#define CP_PHONE_INIT {0}

/* Allocate callback state only. Does not identify, subscribe or pair a phone.
 * local_id is an iAP2 service identifier, distinct from the trusted peer.
 * The optional decoder must come from confirmed platform semantics. No
 * decoder or an unknown value cancels pending setup. Enqueue must copy
 * actions and must never reenter the library during a callback. */
bool cp_phone_prepare(cp_phone *p, cp_broker *b, uint32_t local_id, const cp_attempt *attempt);
/* Dedicated A14 client process with exclusive ownership of its device map.
 * Requires a current cp_broker_expect_link reservation.
 * Call only after independently verifying the authenticated peer and the
 * local device ID. A successful return means the request was queued.
 * Dispatch serially outside callbacks. Retain the binding until the broker
 * disconnect event removes its entry. On broker loss retire the client. */
bool cp_phone_subscribe(cp_phone *p, const cp_pairing *pairing);
/* Serialize with the coordinator after scoped discovery and before forwarding
 * a receiver update. A matching identifier never authenticates a device. */
bool cp_phone_selected(const cp_phone *p, uint64_t generation, const uint8_t *id, size_t n);
/* Claim once before forwarding the selected update. Capture the attempt
 * and AP generation on a dedicated per-attempt channel. A zero return from
 * the factory control call leaves the session waiting for the platform to
 * confirm projection. Nonzero releases this pending attempt once. */
bool cp_phone_claim_controller(cp_phone *p, uint64_t generation, const uint8_t *id, size_t n);
bool cp_phone_control_result(cp_phone *p, uint64_t token, uint64_t peer, uint64_t generation,
                             const uint8_t bluetooth[6], int32_t result);
/* Only an authenticated native receiver Started callback may supply this
 * binding. Resolve peer independently from the session owner. Use a unique
 * nonzero receiver_id for the lifetime of that receiver session. Never
 * construct this event from discovery, socket metadata or HTTP success.
 * Drain broker and control completions before dispatching on the owner thread. */
typedef struct {
    uint64_t token, peer, generation, receiver_id;
    uint32_t ifindex, transport_type;
} cp_receiver_start;
bool cp_phone_receiver_started(cp_phone *p, const cp_receiver_start *event);
/* A separately authenticated receiver owner supplies its live binding and
 * a fresh registration for this same phone when the CarPlay endpoint is
 * listening. Consume synchronously on the serialized thread, exactly once.
 * After consumption even a partial error requires cleanup, never a retry. */
bool cp_phone_carplay_link(cp_phone *p, const cp_receiver_start *live,
                           const cp_registration *source, size_t configuration_size,
                           cp_consume_registration consume, void *user);
/* The native disableBluetooth request carries a deviceID. Supply a fresh
 * binding from the authenticated owner and a session-specific receiver ID.
 * Consume a returned CP_DROP_PEER_BT synchronously for that connection only.
 * This policy check never sends a radio command or changes a global setting. */
cp_action cp_phone_receiver_disable_bt(cp_phone *p, const cp_pairing *live, uint64_t receiver_id,
                                       const uint8_t *device_id, size_t size);
bool cp_phone_receiver_ended(cp_phone *p, uint64_t token, uint64_t peer, uint64_t receiver_id);
/* Pin the interface of the first matching TXT record during discovery. */
bool cp_phone_controller(cp_phone *p, uint64_t token, uint64_t peer, uint64_t generation,
                         uint32_t ap_index, uint32_t result_index, const uint8_t *txt, size_t size);
bool cp_phone_service_event(cp_phone *p);
void cp_phone_disconnected(void *context, uint32_t local_id);
/* Wi-Fi writer for cp_wifi_dispatch, user must be this same phone. */
bool cp_phone_service_write(void *user, const cp_phone *p, const uint8_t *data, size_t size);
/* After draining callbacks, before closing b. */
bool cp_phone_destroy(cp_phone *p);
#endif
