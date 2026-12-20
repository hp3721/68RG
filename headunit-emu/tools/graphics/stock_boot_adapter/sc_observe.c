/* A14 SlaveController call observer, for a local disposable guest only.
 * Never dereference payloads, addresses or getter output arguments.
 * Success of a local request is distinct from receipt by the peer.
 * Each imported operation is called once with its original arguments. */
#define _QNX_SOURCE 1
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "sc_observe.h"

extern int EXFM_getBootFactor(uint32_t *, uint32_t *);
extern int EXFM_getResultAllDef(uint32_t *);
#define NATIVE(sym) static __typeof__(&sym) real_##sym
NATIVE(accept);
NATIVE(mq_send);
NATIVE(mq_receive);
NATIVE(mq_timedreceive_monotonic);
NATIVE(EXFM_getBootFactor);
NATIVE(EXFM_getResultAllDef);
NATIVE(send);
static const unsigned char *local_done;
static int output = -1;
static unsigned seen[SC_END];
static pthread_mutex_t write_lock = PTHREAD_MUTEX_INITIALIZER;

static void record(enum sc_event_type type, int result, int error) {
    int saved = errno;
    unsigned bit = result < 0 ? 1 : result == 0 ? 2 : 4;
    if (output >= 0 && !(__sync_fetch_and_or(&seen[type], bit) & bit)) {
        struct timespec now = {0, 0};
        struct sc_event event;
        clock_gettime(CLOCK_MONOTONIC, &now);
        event.ms = (uint32_t)(now.tv_sec * 1000 + now.tv_nsec / 1000000);
        event.type = type;
        event.result = result;
        event.error = error;
        if (pthread_mutex_lock(&write_lock) == 0) {
            (void)write(output, &event, sizeof(event));
            pthread_mutex_unlock(&write_lock);
        }
    }
    errno = saved;
}

__attribute__((constructor)) static void start(void) {
    int saved = errno;
    unsetenv("LD_PRELOAD");
#define BIND(sym) real_##sym = dlsym(RTLD_NEXT, #sym)
    BIND(accept);
    BIND(send);
    BIND(mq_send);
    BIND(mq_receive);
    BIND(mq_timedreceive_monotonic);
    BIND(EXFM_getBootFactor);
    BIND(EXFM_getResultAllDef);
    local_done = dlsym(RTLD_NEXT, "register_done");
    output = open(SC_EVENTS_FILE, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    record(SC_INIT, !!(real_accept && real_send && real_mq_send && real_mq_receive &&
        real_mq_timedreceive_monotonic && real_EXFM_getBootFactor && real_EXFM_getResultAllDef), 0);
    errno = saved;
}

/* Resolve again if a library constructor invoked an imported function before
 * our own constructor. Never turn a missing symbol into a successful result. */
#define REQUIRE(sym) do { if (!real_##sym) { int prev = errno; BIND(sym); \
    if (!real_##sym) { errno = ENOSYS; return -1; } errno = prev; } } while (0)
int accept(int fd, struct sockaddr *addr, socklen_t *len) {
    int rc;
    REQUIRE(accept);
    if (local_done)
        record(SC_LOCAL_REGISTRATION, !!__atomic_load_n(local_done, __ATOMIC_RELAXED), 0);
    record(SC_ACCEPT_ENTER, 0, 0);
    rc = real_accept(fd, addr, len);
    record(SC_ACCEPT, rc < 0 ? -1 : 0, rc < 0 ? errno : 0);
    return rc;
}
int mq_send(mqd_t q, const char *data, size_t size, unsigned priority) {
    int rc;
    REQUIRE(mq_send);
    rc = real_mq_send(q, data, size, priority);
    record(size == 4 ? SC_WAKE_POST : size == 18 ? SC_REQUEST_POST : SC_OTHER_POST,
           rc, rc < 0 ? errno : 0);
    return rc;
}
static void delivery(ssize_t rc) {
    record(rc == 4 ? SC_WAKE_READ : rc == 18 ? SC_REQUEST_READ : SC_OTHER_READ,
           rc < 0 ? -1 : 0, rc < 0 ? errno : 0);
}
ssize_t mq_receive(mqd_t q, char *data, size_t size, unsigned *priority) {
    ssize_t rc;
    REQUIRE(mq_receive);
    rc = real_mq_receive(q, data, size, priority);
    delivery(rc);
    return rc;
}
ssize_t mq_timedreceive_monotonic(mqd_t q, char *data, size_t size,
                                  unsigned *priority, const struct timespec *deadline) {
    ssize_t rc;
    REQUIRE(mq_timedreceive_monotonic);
    record(SC_WAIT_ENTER, 0, 0);
    rc = real_mq_timedreceive_monotonic(q, data, size, priority, deadline);
    delivery(rc);
    return rc;
}
int EXFM_getBootFactor(uint32_t *factor, uint32_t *state) {
    int rc;
    REQUIRE(EXFM_getBootFactor);
    rc = real_EXFM_getBootFactor(factor, state);
    record(SC_FACTOR, rc, 0);
    return rc;
}
int EXFM_getResultAllDef(uint32_t *result) {
    int rc;
    REQUIRE(EXFM_getResultAllDef);
    record(SC_DEFAULTS_ENTER, 0, 0);
    rc = real_EXFM_getResultAllDef(result);
    record(SC_DEFAULTS, rc, 0);
    return rc;
}
ssize_t send(int fd, const void *data, size_t size, int flags) {
    ssize_t rc;
    REQUIRE(send);
    rc = real_send(fd, data, size, flags);
    record(size == 9 ? SC_SEND_NINE : SC_SEND_OTHER,
           rc < 0 ? -1 : (size_t)rc == size ? 0 : 1, rc < 0 ? errno : 0);
    return rc;
}
