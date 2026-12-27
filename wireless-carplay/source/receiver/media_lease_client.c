#define _GNU_SOURCE
#include "media_lease.h"
#include "media_lease_wire.h"
#include "physical_paths.h"
#include "peer_identity.h"
#include <errno.h>
#include <stddef.h>
#include <pthread.h>
#include <string.h>
#include <sys/un.h>
typedef struct {
    uint64_t id;
    int fd;
} client_slot;
static client_slot slots[GR86_MEDIA_LIMIT];
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
__attribute__((constructor)) static void install_sink(void)
{
    gr86_receiver_lifetime_set_sink(gr86_media_client_sink, NULL);
}
static int connect_owner(void)
{
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    const char name[] = GR86_MEDIA_SOCKET;
    if (sizeof name > sizeof a.sun_path)
        return -1;
    memcpy(a.sun_path + 1, name, sizeof name);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    if (connect(fd, (void *)&a, offsetof(struct sockaddr_un, sun_path) + sizeof name) ||
        !gr86_peer_identity(fd, GR86_PEER_AP_OWNER)) {
        close(fd);
        return -1;
    }
    return fd;
}
void gr86_media_client_sink(const gr86_receiver_event *event, void *unused)
{
    (void)unused;
    int saved = errno;
    if (!event || !event->lifetime_id || !event->ifindex)
        return;
    pthread_mutex_lock(&mutex);
    client_slot *s = NULL;
    for (unsigned i = 0; i < GR86_MEDIA_LIMIT; i++)
        if (slots[i].id == event->lifetime_id) {
            s = &slots[i];
            break;
        }
    if (event->kind == GR86_RECEIVER_FINALIZED || event->kind == GR86_RECEIVER_LOST) {
        if (s) {
            if (s->fd >= 0)
                close(s->fd);
            *s = (client_slot){0};
        }
        pthread_mutex_unlock(&mutex);
        errno = saved;
        return;
    }
    /* No observer lock is held during sink calls. Query while holding the
     * client mutex: a later terminal sink serializes behind this send and
     * closes it; an already-retired lifetime can never reconnect. */
    if (!gr86_receiver_lifetime_is_live(event->lifetime_id)) {
        if (s) {
            if (s->fd >= 0)
                close(s->fd);
            *s = (client_slot){0};
        }
        pthread_mutex_unlock(&mutex);
        errno = saved;
        return;
    }
    if (event->kind == GR86_RECEIVER_CREATE && s) {
        pthread_mutex_unlock(&mutex);
        errno = saved;
        return;
    }
    if (event->kind == GR86_RECEIVER_CREATE && !s) {
        /* Retired records may await their terminal sink on another thread.
         * Prune them using the authoritative table, keeping capacity equal
         * to its 32 live records without evicting any live failed attempt. */
        for (unsigned i = 0; i < GR86_MEDIA_LIMIT; i++)
            if (slots[i].id && !gr86_receiver_lifetime_is_live(slots[i].id)) {
                if (slots[i].fd >= 0)
                    close(slots[i].fd);
                slots[i] = (client_slot){0};
            }
        for (unsigned i = 0; i < GR86_MEDIA_LIMIT; i++)
            if (!slots[i].id) {
                s = &slots[i];
                *s = (client_slot){event->lifetime_id, connect_owner()};
                break;
            }
    }
    if (s && s->fd >= 0) {
        bool keep = event->kind == GR86_RECEIVER_CREATE || event->kind == GR86_RECEIVER_START;
        if (keep) {
            gr86_media_packet p = {GR86_MEDIA_MAGIC, event->kind, event->ifindex, 0,
                                   event->lifetime_id};
            struct {
                gr86_media_packet header;
                char name[128];
            } msg = {.header = p};
            size_t size = sizeof p;
            if (event->kind == GR86_RECEIVER_START && event->name[0]) {
                memcpy(msg.name, event->name, sizeof msg.name);
                size = sizeof msg;
            }
            keep = send(s->fd, &msg, size, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)size;
        }
        if (!keep) {
            close(s->fd);
            s->fd = -1; /* No retry until this lifetime retires. */
        }
    }
    pthread_mutex_unlock(&mutex);
    errno = saved;
}
