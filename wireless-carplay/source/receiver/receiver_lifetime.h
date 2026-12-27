#ifndef GR86_RECEIVER_LIFETIME_H
#define GR86_RECEIVER_LIFETIME_H
#include <stdint.h>
#include <stdbool.h>
typedef enum {
    GR86_RECEIVER_CREATE,
    GR86_RECEIVER_START,
    GR86_RECEIVER_FINALIZED,
    GR86_RECEIVER_LOST
} gr86_receiver_event_kind;
typedef struct {
    gr86_receiver_event_kind kind;
    uint64_t lifetime_id;
    uint32_t ifindex, transport;
    char name[128];
} gr86_receiver_event;
/* LOST retires observation when registration removes lifecycle callbacks;
 * it does not assert that the stock session finalized. Retire its resource
 * hold and never reactivate that lifetime ID from a delayed START. */
/* Configure only while receiver dispatch is quiescent. Sink must copy events,
 * must not throw/unwind, and must not perform blocking radio operations.
 * CREATE may repeat if Started overlaps publication; sinks must treat it
 * idempotently and check is_live before CREATE/START. Events do not assert
 * peer identity or authorize Bluetooth operations. */
typedef void (*gr86_receiver_sink)(const gr86_receiver_event *, void *);
void gr86_receiver_lifetime_set_sink(gr86_receiver_sink, void *);
/* Authoritative observation lifetime, not a peer identity or radio state.
 * Safe in sinks: observer never holds its record mutex while invoking sink. */
bool gr86_receiver_lifetime_is_live(uint64_t);
#endif
