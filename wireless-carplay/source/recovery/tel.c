#define _GNU_SOURCE
#include "recovery.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/inotify.h>
#include <string.h>
#define PUBLIC __attribute__((visibility("default")))
/* The TEL bridge includes this file directly.
 * The idle check and AP admission share g_lock. No WDMS call under g_lock. */
static pthread_mutex_t intent_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t listen_once = PTHREAD_ONCE_INIT;
static bool online, issued, manual_off;
static uint64_t last_intent, lifetime_start, held;
static bool blocked;
typedef int (*switch_fn)(unsigned);
typedef void (*intent_fn)(unsigned *);
static switch_fn factory;
static intent_fn requested;
static int (*current_mode)(unsigned *);
static bool read_ticket(struct ticket *t)
{
    int dir = open(RUN, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return false;
    struct stat st;
    int fd = -1;
    if (!fdstat(dir, &st) && st.st_uid == 0 && !(st.st_mode & 0022))
        fd = openat(dir, "state", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(dir);
    if (fd < 0)
        return false;
    bool ok = !fdstat(fd, &st) && S_ISREG(st.st_mode) && !st.st_uid && !(st.st_mode & 0022) &&
              st.st_size == sizeof *t && read(fd, t, sizeof *t) == sizeof *t;
    close(fd);
    return ok;
}
static bool hold_ap(struct ticket t)
{
    pthread_mutex_lock(&g_lock);
    bool idle = can_start_locked();
    if (t.phase == RESTORED) {
        if (held == t.id && !blocked && g_phase == BRIDGE_PHASE_IDLE)
            recovery_hold = false;
    } else {
        if (!held) {
            held = t.id;
            blocked = !idle;
        }
        recovery_hold = true;
        if (held != t.id || t.phase == FAILED)
            blocked = true;
    }
    pthread_mutex_unlock(&g_lock);
    return !blocked && held == t.id;
}
static int submit(struct ticket t, uint64_t now)
{
    if (!hold_ap(t) || t.phase != REQUEST || !online || issued || manual_off || !factory ||
        !requested || !current_mode || !t.id || !t.since || t.since <= lifetime_start ||
        t.since <= last_intent || now < t.since || now >= t.deadline ||
        t.deadline > t.since + 17000000)
        return -1;
    unsigned want = ~0u;
    requested(&want);
    if (want != 1)
        return -1;
    unsigned current = ~0u;
    if (current_mode(&current) != 0)
        return -1;
    /* Matched WDMS rejects ON -> ON at 0x301da50451. Never synthesize
     * an OFF transition in response to an ambiguous state. */
    if (current != 0)
        return -2;
    struct ticket latest;
    if (!access("/run/nologin", F_OK) || !access("/run/systemd/shutdown/scheduled", F_OK) ||
        !read_ticket(&latest) || memcmp(&t, &latest, sizeof t) ||
        micros(CLOCK_MONOTONIC) >= t.deadline)
        return -1;
    issued = true;
    return factory(1) == 0 ? 1 : 0;
}
static void *listen_recovery(void *unused)
{
    (void)unused;
    int fd = inotify_init1(IN_CLOEXEC);
    if (fd < 0)
        return NULL;
    if (inotify_add_watch(fd, RUN, IN_MOVED_TO | IN_DELETE_SELF | IN_MOVE_SELF) < 0) {
        close(fd);
        return NULL;
    }
    char events[4096];
    for (;;) {
        struct ticket t;
        if (read_ticket(&t)) {
            pthread_mutex_lock(&intent_lock);
            int result = submit(t, micros(CLOCK_MONOTONIC));
            pthread_mutex_unlock(&intent_lock);
            if (t.phase == REQUEST)
                fprintf(stderr, "wlan: WDMS station request %s\n",
                        result == -2  ? "withheld (manager still on or transitioning)"
                        : result == 1 ? "submitted"
                        : result == 0 ? "rejected"
                                      : "withheld");
        }
        ssize_t n = read(fd, events, sizeof events);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        bool lost = false;
        for (size_t i = 0; i < (size_t)n;) {
            struct inotify_event e;
            memcpy(&e, events + i, sizeof e);
            lost |= (e.mask & (IN_IGNORED | IN_Q_OVERFLOW | IN_DELETE_SELF | IN_MOVE_SELF)) != 0;
            i += sizeof e + e.len;
        }
        if (lost)
            break;
    }
    close(fd);
    return NULL;
}
static void start_listener(void)
{
    pthread_t id;
    if (!pthread_create(&id, NULL, listen_recovery, NULL))
        pthread_detach(id);
}
static void recovery_online(bool live)
{
    int saved = errno;
    pthread_mutex_lock(&intent_lock);
    online = live;
    if (live) {
        lifetime_start = micros(CLOCK_MONOTONIC);
        factory = (switch_fn)dlsym(RTLD_NEXT, "WDMS_WiFiSwitchMode_Req");
        requested = (intent_fn)dlsym(RTLD_DEFAULT, "wdms_wifi_dev_swmd_GetReqMode");
        current_mode = (int (*)(unsigned *))dlsym(RTLD_DEFAULT, "WDMS_WiFiGetMode_Req");
        pthread_once(&listen_once, start_listener);
    }
    pthread_mutex_unlock(&intent_lock);
    errno = saved;
}
/* Preserve native user requests, including ones concurrent with recovery.
 * A later OFF always queues after an already committed recovery request. */
PUBLIC int WDMS_WiFiSwitchMode_Req(unsigned mode)
{
    int saved = errno;
    switch_fn next = (switch_fn)dlsym(RTLD_NEXT, "WDMS_WiFiSwitchMode_Req");
    pthread_mutex_lock(&intent_lock);
    last_intent = micros(CLOCK_MONOTONIC);
    manual_off = mode != 1;
    pthread_mutex_unlock(&intent_lock);
    errno = saved;
    return next ? next(mode) : -1;
}
