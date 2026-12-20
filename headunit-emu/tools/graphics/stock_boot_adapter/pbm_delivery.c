/* QEMU-only scheduling model for A14's eight process monitors. QNX TCG can
 * take longer to scan processes than the timer period. Avoid accumulating
 * duplicate checks behind PBM's own mutex. Never infer a successful check,
 * change monitored targets or alter a reset result. A slow scan coalesces
 * missed ticks, preserving the original phase of the next scheduled tick. */
#define _QNX_SOURCE 1
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

struct delivery {
    void (*callback)(union sigval);
    union sigval value;
    timer_t id;
    int registered;
    unsigned generation;
    uint64_t next, period;
};
/* PBM creates the eight timers once and exits when the boot wait ends.
 * Keep their cells alive through deletion, even if a callback is in flight. */
static struct delivery timers[8];
static unsigned used;
static unsigned created;
static unsigned overlap;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int (*native_create)(clockid_t, struct sigevent *, timer_t *);
static int (*native_set)(timer_t, int, const struct itimerspec *, struct itimerspec *);
static int (*native_delete)(timer_t);

static void report(const char *name) {
    int saved = errno;
    int fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd >= 0) close(fd);
    errno = saved;
}
__attribute__((constructor)) static void init(void) {
    unsetenv("LD_PRELOAD");
    native_create = dlsym(RTLD_NEXT, "timer_create");
    native_set = dlsym(RTLD_NEXT, "timer_settime");
    native_delete = dlsym(RTLD_NEXT, "timer_delete");
}
#define SECOND 1000000000ULL
static uint64_t ns(struct timespec ts) {
    return (uint64_t)ts.tv_sec * SECOND + (uint64_t)ts.tv_nsec;
}
static struct timespec as_time(uint64_t value) {
    struct timespec t = {(time_t)(value / SECOND), (long)(value % SECOND)};
    return t;
}
static struct delivery *lookup(timer_t id) {
    unsigned i;
    for (i = 0; i < sizeof(timers) / sizeof(timers[0]); ++i)
        if (timers[i].registered && timers[i].id == id) return &timers[i];
    return NULL;
}
static void dispatch(union sigval arg) {
    struct delivery *d = arg.sival_ptr;
    int missed = 0, failed = 0;
    unsigned generation;
    pthread_mutex_lock(&lock);
    generation = d->generation;
    pthread_mutex_unlock(&lock);
    d->callback(d->value);
    pthread_mutex_lock(&lock);
    if (d->registered && d->period && d->generation == generation) {
        struct timespec now;
        struct itimerspec once = {0};
        if (clock_gettime(CLOCK_MONOTONIC, &now)) {
            failed = 1;
        } else {
            d->next += d->period;
            if (d->next <= ns(now)) {
                d->next += (1 + (ns(now) - d->next) / d->period) * d->period;
                missed = 1;
            }
            once.it_value = as_time(d->next);
            failed = native_set(d->id, TIMER_ABSTIME, &once, NULL) != 0;
        }
    }
    pthread_mutex_unlock(&lock);
    if (missed && !__atomic_exchange_n(&overlap, 1, __ATOMIC_RELAXED))
        report("/dev/shmem/gr86_pbm_overlap");
    if (failed) report("/dev/shmem/gr86_pbm_rearm_failed");
}
int timer_create(clockid_t clk, struct sigevent *ev, timer_t *id) {
    struct sigevent wrapped;
    unsigned i;
    int rc;
    if (!native_create) {
        errno = ENOSYS;
        return -1;
    }
    if (!native_set || !native_delete || clk != CLOCK_MONOTONIC || !ev ||
        ev->sigev_notify != SIGEV_THREAD || !ev->sigev_notify_function ||
        !ev->sigev_value.sival_ptr)
        return native_create(clk, ev, id);
    i = __atomic_fetch_add(&used, 1, __ATOMIC_RELAXED);
    if (i >= sizeof(timers) / sizeof(timers[0])) return native_create(clk, ev, id);
    timers[i].callback = ev->sigev_notify_function;
    timers[i].value = ev->sigev_value;
    wrapped = *ev;
    wrapped.sigev_notify_function = dispatch;
    wrapped.sigev_value.sival_ptr = &timers[i];
    rc = native_create(clk, &wrapped, id);
    if (!rc) {
        pthread_mutex_lock(&lock);
        timers[i].id = *id;
        timers[i].registered = 1;
        pthread_mutex_unlock(&lock);
    }
    /* Count successful registrations only. Creation does not prove arming. */
    if (!rc && __atomic_add_fetch(&created, 1, __ATOMIC_RELAXED) == 8)
        report("/dev/shmem/gr86_pbm_eight");
    return rc;
}

/* Stock PBM uses a relative first tick, same period, no old-value query.
 * A disarm or deletion also cancels rearming by any running callback. */
int timer_settime(timer_t id, int flags, const struct itimerspec *value,
                  struct itimerspec *old) {
    struct timespec now;
    struct delivery *d;
    int rc;
    if (!native_set) { errno = ENOSYS; return -1; }
    pthread_mutex_lock(&lock);
    d = lookup(id);
    if (d && flags == 0 && old == NULL && value &&
        ns(value->it_value) && ns(value->it_interval) == ns(value->it_value)) {
        struct itimerspec once = *value;
        if (clock_gettime(CLOCK_MONOTONIC, &now)) {
            int saved = errno;
            pthread_mutex_unlock(&lock);
            report("/dev/shmem/gr86_pbm_rearm_failed");
            errno = saved;
            return -1;
        }
        once.it_interval = as_time(0);
        rc = native_set(id, flags, &once, NULL);
        if (!rc) {
            ++d->generation;
            d->period = ns(value->it_interval);
            d->next = ns(now) + ns(value->it_value);
        }
    } else {
        rc = native_set(id, flags, value, old);
        if (d && !rc) {
            ++d->generation;
            d->period = 0;
        }
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int timer_delete(timer_t id) {
    struct delivery *d;
    int rc;
    if (!native_delete) { errno = ENOSYS; return -1; }
    pthread_mutex_lock(&lock);
    d = lookup(id);
    rc = native_delete(id);
    if (d && !rc) {
        d->registered = 0;
        ++d->generation;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}
