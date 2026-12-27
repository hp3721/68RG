/* A14 AAAM lifecycle observer. The stock call always receives the original arguments.
 * Nothing here waits for an observer, alters a registration or touches a
 * data channel. AAAM serializes these events on its device queue. No
 * endpoint, device number or payload is logged. The listener must be a
 * separate, privileged selected-session owner. */
#define _GNU_SOURCE
#include "iap-route.h"
#include "telephone.h"
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <poll.h>
#include <stdatomic.h>
#include <time.h>
static pthread_mutex_t route_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t route_thread;
static bool route_thread_started;
static atomic_bool route_stopping;
static uint64_t route_epoch;

static int endpoint = -1;
static bool announce(void *, uint64_t, const uint8_t *, const uint8_t *);
static cp_telephone source = {.notify = announce};

static void retire(void)
{
    if (endpoint >= 0)
        close(endpoint);
    endpoint = -1;
}

static bool attach(void)
{
    struct ucred peer = {0};
    socklen_t n = sizeof peer;
    endpoint = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    /* Reconnect only through the same local endpoint, requiring a
     * privileged peer on every connection. */
    if (endpoint < 0 || connect(endpoint, (const struct sockaddr *)&gr86_local, GR86_NAME_LEN) ||
        getsockopt(endpoint, SOL_SOCKET, SO_PEERCRED, &peer, &n) || n != sizeof peer ||
        peer.pid <= 1 || peer.uid != 0) {
        retire();
        return false;
    }
    /* A new stream is a new owner lifetime. Keep the serial high-water mark,
     * discard pending offers, and never replay a device observed while down. */
    ++route_epoch;
    source.live = false;
    source.blocked = false;
    return true;
}

/* Establish readiness independently of phone events. The optional owner may
 * start long after stock telephone startup or restart during this boot. */
static void *maintain_route(void *unused)
{
    (void)unused;
    while (!atomic_load(&route_stopping)) {
        pthread_mutex_lock(&route_lock);
        if (endpoint >= 0) {
            struct pollfd p = {.fd = endpoint, .events = POLLIN | POLLHUP | POLLERR};
            int ready = poll(&p, 1, 0);
            /* The protocol sends no data back to this observer. A packet,
             * EOF or blocked stream retires this owner lifetime. */
            if (source.blocked || (ready > 0 && p.revents) || (ready < 0 && errno != EINTR)) {
                retire();
            }
        }
        if (endpoint < 0)
            (void)attach();
        pthread_mutex_unlock(&route_lock);
        struct timespec pause = {.tv_nsec = 100000000};
        nanosleep(&pause, NULL);
    }
    return NULL;
}

__attribute__((constructor)) static void gr86_tel_start(void)
{
    int saved = errno;
    (void)attach();
    route_thread_started = pthread_create(&route_thread, NULL, maintain_route, NULL) == 0;
    errno = saved;
}

__attribute__((destructor)) static void gr86_tel_stop(void)
{
    atomic_store(&route_stopping, true);
    if (route_thread_started)
        pthread_join(route_thread, NULL);
    retire();
}

static bool publish(const struct gr86_offer *packet)
{
    if (endpoint >= 0 && send(endpoint, packet, sizeof *packet, MSG_NOSIGNAL | MSG_DONTWAIT) ==
                             (ssize_t)sizeof *packet)
        return true;
    retire();
    return false;
}

static bool announce(void *unused, uint64_t number, const uint8_t *local, const uint8_t *remote)
{
    (void)unused;
    struct gr86_offer packet = {.number = number, .action = local ? GR86_ADD : GR86_WITHDRAW};
    if (local) {
        /* Device callbacks never wait for an optional owner to appear. */
        if (endpoint < 0)
            return false;
        memcpy(packet.local, local, sizeof packet.local);
        memcpy(packet.remote, remote, sizeof packet.remote);
    }
    return publish(&packet);
}

typedef int (*detection_fn)(uint16_t, unsigned, unsigned, const uint8_t *, const uint8_t *,
                            const void *, const void *);

__attribute__((visibility("default"))) int
Aaam_iap_DeviceDetection(uint16_t type, unsigned app, unsigned event, const uint8_t *remote,
                         const uint8_t *local, const void *x, const void *y)
{
    int before = errno;
    detection_fn stock = (detection_fn)dlsym(RTLD_NEXT, "Aaam_iap_DeviceDetection");
    if (!stock || stock == Aaam_iap_DeviceDetection)
        return 1;
    pthread_mutex_lock(&route_lock);
    uint64_t epoch = route_epoch;
    uint64_t number = cp_telephone_observe(&source, type, app, event, remote, local);
    pthread_mutex_unlock(&route_lock);
    errno = before;
    int result = stock(type, app, event, remote, local, x, y);
    int after = errno;
    pthread_mutex_lock(&route_lock);
    /* Stock may run while the worker reconnects. An old completion must
     * never commit or cancel an offer on the replacement connection. */
    if (epoch != route_epoch)
        number = 0;
    if (number && source.live && source.serial == number) {
        if (result)
            cp_telephone_cancel(&source, number);
        else if (!publish(&(struct gr86_offer){.number = number, .action = GR86_SUBMITTED})) {
            source.live = false;
            source.blocked = true;
        }
    }
    pthread_mutex_unlock(&route_lock);
    errno = after;
    return result;
}
