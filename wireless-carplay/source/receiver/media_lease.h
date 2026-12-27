#ifndef GR86_MEDIA_LEASE_H
#define GR86_MEDIA_LEASE_H
#include <stdbool.h>
#include <stdint.h>
#include <poll.h>
#include "receiver_lifetime.h"
#define GR86_MEDIA_LIMIT 32
typedef struct {
    int fd;
    uint64_t id;
    bool created, active;
} gr86_media_slot;
typedef struct {
    int listener;
    uint64_t generation;
    uint32_t ifindex;
    bool setup;
    gr86_media_slot slots[GR86_MEDIA_LIMIT];
} gr86_media_owner;
/* All owner operations execute on the existing AP owner thread. */
bool gr86_media_owner_open(gr86_media_owner *, uint64_t, uint32_t);
void gr86_media_owner_close(gr86_media_owner *);
bool gr86_media_owner_alive(gr86_media_owner *, int selected);
unsigned gr86_media_owner_poll(const gr86_media_owner *, struct pollfd *);
/* Install explicitly with gr86_receiver_lifetime_set_sink; no constructor. */
void gr86_media_client_sink(const gr86_receiver_event *, void *);
#endif
