#ifndef GR86_IAP_ROUTE_WATCH_H
#define GR86_IAP_ROUTE_WATCH_H
#include "broker.h"
#include <poll.h>

/* The monitor lives at most as long as one broker and one proc_tel.
 * These fields only correlate a guest telephone add with a local route.
 * No phone data is accepted here and no pairing is authorized here. */
typedef struct {
    cp_broker *broker;
    void (*report)(const char *);
    struct pollfd input;
    bool attached, submitted, matched;
    /* A matched link is unusable as soon as either side disconnects.
     * Reserve the next serial only after both sides and the queue drain. */
    bool pre_match_drain, draining, waiting_withdraw, waiting_broker;
    uint64_t serial;
    uint32_t candidate;
    uint8_t remote[6], local_bt[6];
    /* Optional projection telemetry. Zero disables output. Ordinals
     * count matches in this observer, independently of telephone IDs. */
    int lifetime_fd;
    uint64_t ordinal;
} gr86_route;

void gr86_route_open(gr86_route *, cp_broker *, void (*)(const char *));
void gr86_route_read(gr86_route *, short);
void gr86_route_notice(gr86_route *, const cp_broker_notice *, uint32_t);
void gr86_route_close(gr86_route *);
#endif
