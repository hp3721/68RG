#ifndef GR86_CARPLAY_BROKER_H
#define GR86_CARPLAY_BROKER_H
#include "session.h"
#include "transport.h"
#include <sys/types.h>
#ifdef GR86_IAP_TRANSPORT_COUNTS
#include "iap-transport-counts.h"
#endif

/* A14 local client. Initialize once per process. Serial use only.
 * Destroy all phone bindings before closing the broker. */
typedef struct {
    void *ctx;
    int fd;
    bool connected;
    /* Scoped to this one service connection. Never a trusted phone ID. */
    uint32_t route;
    uint64_t generation;
    bool pending;
    uint64_t last_connection,expected_generation,claimed_connection;
    uint8_t remote[6];
#ifdef GR86_IAP_TRANSPORT_COUNTS
    /* Optional emulator observation only. No route decision reads this. */
    gr86_iap_transport_counts transport;
#endif
} cp_broker;
#define CP_BROKER_INIT {.fd=-1}

/* Caller supplies the PID of the broker it started. A zero PID is reserved
 * for a negative control with no broker running. Close after every attempt. */
bool cp_broker_open(cp_broker *b, pid_t expected);
bool cp_broker_close(cp_broker *b);

/* Before device detection, the telephone owner supplies a strictly
 * increasing connection serial and the two distinct Bluetooth addresses.
 * Only one add may be outstanding. Cancel on detection failure, timeout or
 * link loss. This check correlates events and grants no authentication. */
bool cp_broker_expect_link(cp_broker *b,uint64_t connection,
                           const uint8_t local[6],const uint8_t remote[6]);
void cp_broker_cancel_link(cp_broker *b,uint64_t connection);
/* One registration opportunity per pending link, before its first list.
 * The caller still checks platform and callback readiness independently. */
bool cp_broker_claim_registration(cp_broker *b,uint64_t connection);
bool cp_broker_matches_link(const cp_broker *b,uint64_t connection,
                            uint32_t route,const uint8_t remote[6]);
/* Reprove one same-route list refresh against the caller's still-live owner.
 * The caller must have matched the link immediately before dispatching that
 * list and must stop on any detach, competing list or later refresh. */
bool cp_broker_reprove_refresh(cp_broker *b,uint64_t connection,
                               uint32_t route,const uint8_t remote[6],
                               uint64_t previous_generation);

/* Before subscription, dispatch one event on the dedicated client. A
 * candidate identifies a local route only. The owner must independently
 * confirm its authenticated pairing and session before using it. No label,
 * address or other identifier is copied. Drain until CP_LIST_EMPTY.
 * State notices alone cannot establish a route. A matching detach or
 * replacement list invalidates the previous selection. Stop on CP_LIST_ERROR. */
typedef enum { CP_LIST_ERROR, CP_LIST_EMPTY, CP_LIST_SKIP, CP_LIST_BLUETOOTH } cp_list_result;
typedef enum {
    CP_NOTICE_UNKNOWN, CP_NOTICE_IDLE, CP_NOTICE_LIST,
    CP_NOTICE_STATE, CP_NOTICE_DETACH, CP_NOTICE_GONE
} cp_broker_notice_kind;
typedef struct {
    cp_broker_notice_kind kind;
    uint64_t generation;
    bool selected;  /* A unique route exists, possibly still pending. */
    bool cleared;   /* The previous route was lost or replaced. */
    bool drained;   /* Current idle snapshot, never a lasting guarantee. */
    bool empty_list; /* A zero-entry list, not an ambiguous selection. */
} cp_broker_notice;
/* Optional notice describes the event and resulting local selection only.
 * Only CP_LIST_BLUETOOTH publishes a candidate. Neither proves identity.
 * A peer hangup is CP_LIST_ERROR with CP_NOTICE_GONE. */
cp_list_result cp_broker_observe(cp_broker *b,uint32_t *candidate,cp_broker_notice *notice);
cp_list_result cp_broker_next_bluetooth(cp_broker *b,uint32_t *candidate);
/* Verify an informational notice retained an already proved route. The
 * broker socket may still contain the next event, so this does not require
 * it to be idle. Call only after CP_LIST_SKIP and a prior link match. */
bool cp_broker_retained_after_skip(const cp_broker *b,uint64_t connection,
                                   uint32_t route,const uint8_t remote[6],
                                   uint64_t prior_generation);
int cp_broker_devices(void *context,const void *list);

/* Return CP_RELEASE only for a confirmed transport loss with a matching
 * pending session. The caller owns cleanup and must stop polling on loss. */
cp_action cp_broker_loss(cp_broker *b, cp_session *s, uint64_t token, uint64_t peer);
#endif
