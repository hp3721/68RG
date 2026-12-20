/* A14 isolated BusProxy observation, one writer per paired QNX boot.
 * Include with GR86_BUS_WAIT_READER defined in the periodic observer only.
 * No raw handles, command numbers, addresses, thread IDs or buffers in RAM.
 */
#ifndef GR86_BUS_WAIT_H
#define GR86_BUS_WAIT_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define GR86_BW_SHM "/gr86-bus-wait-v1"
#define GR86_BW_READY 0x42570101u
#define GR86_BW_SLOTS 64u
#define GR86_BW_SLOW_MS 100u
#define GR86_BW_LOAD(v) __atomic_load_n(&(v), __ATOMIC_RELAXED)

enum gr86_bw_kind {
    BW_PIPE_CREATE, BW_PIPE_READ, BW_PIPE_WRITE, BW_PIPE_CLOSE,
    BW_BUS_REGISTER, BW_BUS_UNREGISTER, BW_BUS_SEND, BW_BUS_SET,
    BW_BUS_RECEIVE, BW_BUS_CONTROL, BW_COUNT
};

struct gr86_bw_stat {
    uint64_t longest;  /* high half elapsed ms, low half start ms */
    uint32_t started, done, failed, again, slow, first_ms, last_ms;
};

struct gr86_bw_page {
    uint32_t ready, starts, slot_misses, clock_errors, untracked;
    struct gr86_bw_stat stats[BW_COUNT];
    uint64_t active[GR86_BW_SLOTS]; /* start ms, then fixed kind + 1 */
};

static inline int gr86_bw_clock(uint32_t *ms) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return 0;
    *ms = (uint32_t)((uint64_t)t.tv_sec * 1000u + t.tv_nsec / 1000000);
    return 1;
}

#ifdef GR86_BUS_WAIT_READER
#include <stdio.h>

static inline const struct gr86_bw_page *gr86_bw_attach(void) {
    const struct gr86_bw_page *page = NULL;
    struct stat st;
    int fd = shm_open(GR86_BW_SHM, O_RDONLY, 0);
    if (fd < 0) return NULL;
    if (!fstat(fd, &st) && st.st_size == (off_t)sizeof(*page)) {
        void *map = mmap(NULL, sizeof(*page), PROT_READ, MAP_SHARED, fd, 0);
        if (map != MAP_FAILED) page = map;
    }
    close(fd);
    return page;
}

/* One sampling thread. Call from an existing cadence. Only changes and
 * sustained waits are printed. Concurrent counts can straddle a snapshot. */
static inline void gr86_bus_wait_sample(void) {
    static const char *const labels[BW_COUNT] = {
        "pipe_create", "pipe_read", "pipe_write", "pipe_close",
        "bus_register", "bus_unregister", "bus_send", "bus_set",
        "bus_receive", "bus_control"
    };
    static const struct gr86_bw_page *page;
    static uint32_t prior[BW_COUNT], previous_active[BW_COUNT];
    static uint32_t last_starts, last_misses, last_errors, last_untracked;
    uint32_t active[BW_COUNT] = {0}, oldest[BW_COUNT] = {0};
    uint32_t now, starts, misses, errors, untracked;
    unsigned i;
    int saved = errno;

    if (!page) page = gr86_bw_attach();
    if (!page || __atomic_load_n(&page->ready, __ATOMIC_ACQUIRE) != GR86_BW_READY ||
        !gr86_bw_clock(&now)) goto out;
    starts = GR86_BW_LOAD(page->starts);
    misses = GR86_BW_LOAD(page->slot_misses);
    errors = GR86_BW_LOAD(page->clock_errors);
    untracked = GR86_BW_LOAD(page->untracked);
    if (starts != last_starts || misses != last_misses || errors != last_errors ||
        untracked != last_untracked) {
        printf("GR86_BUS_WAIT status=online t_ms=%u starts=%u slot_misses=%u clock_errors=%u untracked=%u\n",
               now, starts, misses, errors, untracked);
        last_starts = starts;
        last_misses = misses;
        last_errors = errors;
        last_untracked = untracked;
    }
    for (i = 0; i < GR86_BW_SLOTS; ++i) {
        uint64_t v = GR86_BW_LOAD(page->active[i]);
        unsigned kind = (uint32_t)v - 1u;
        uint32_t age = now - (uint32_t)(v >> 32);
        /* A call can start after 'now' while this snapshot is being read. */
        if (kind >= BW_COUNT || age > INT32_MAX) continue;
        ++active[kind];
        if (age > oldest[kind]) oldest[kind] = age;
    }
    for (i = 0; i < BW_COUNT; ++i) {
        const struct gr86_bw_stat *s = &page->stats[i];
        uint32_t done = __atomic_load_n(&s->done, __ATOMIC_ACQUIRE);
        uint64_t high;
        if (done == prior[i] && !active[i] && !previous_active[i]) continue;
        high = GR86_BW_LOAD(s->longest);
        printf("GR86_BUS_WAIT op=%s t_ms=%u started=%u done=%u failed=%u again=%u slow=%u "
               "first_ms=%u last_ms=%u max_ms=%u max_start_ms=%u active=%u oldest_ms=%u\n",
               labels[i], now, GR86_BW_LOAD(s->started), done, GR86_BW_LOAD(s->failed),
               GR86_BW_LOAD(s->again), GR86_BW_LOAD(s->slow), GR86_BW_LOAD(s->first_ms),
               GR86_BW_LOAD(s->last_ms), (uint32_t)(high >> 32), (uint32_t)high,
               active[i], oldest[i]);
        prior[i] = done;
        previous_active[i] = active[i];
    }
out:
    errno = saved;
}
#endif
#endif
