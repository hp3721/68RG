/* Passive preload for the isolated A14 QNX BusProxy process only.
 * Statistics live in one RAM page. No logger, worker, per-call allocation,
 * extra descriptor query, I/O buffer access or change to application flags.
 */
#define _QNX_SOURCE 1
#ifndef __QNXNTO__
#define _GNU_SOURCE 1
#endif
#include "bus_wait.h"
#include <dlfcn.h>
#ifdef __QNXNTO__
#include <devctl.h>
#else
/* Only for the offline ABI fixture. */
#include <sys/uio.h>
typedef struct iovec iov_t;
#endif

#define BW_INC(v) __atomic_fetch_add(&(v), 1u, __ATOMIC_RELAXED)
#define BW_SET(v, x) __atomic_store_n(&(v), (x), __ATOMIC_RELAXED)
#define BW_ENDS 4096u

_Static_assert(sizeof(struct gr86_bw_page) <= 4096, "BusProxy statistics must fit one page");
_Static_assert(__atomic_always_lock_free(8, 0), "A14 x86-64 lock-free counters required");

static struct gr86_bw_page *bw_page;
static unsigned char bw_end[BW_ENDS];  /* process-local pipe end classification */
static __typeof__(&pipe) bw_real_pipe;
static __typeof__(&read) bw_real_read;
static __typeof__(&write) bw_real_write;
static __typeof__(&close) bw_real_close;
static int (*bw_real_devctlv)(int, int, int, int, const iov_t *, const iov_t *, int *);

struct bw_call {
    struct gr86_bw_stat *stats;
    uint64_t *slot;
    uint32_t start;
};

/* Also handle a call made by an earlier library constructor. */
#define BW_LOOKUP(name) do { \
    if (!__atomic_load_n(&bw_real_##name, __ATOMIC_ACQUIRE)) { \
        int bw_saved = errno; \
        __typeof__(bw_real_##name) bw_target = dlsym(RTLD_NEXT, #name); \
        if (bw_target) __atomic_store_n(&bw_real_##name, bw_target, __ATOMIC_RELEASE); \
        errno = bw_saved; \
    } \
} while (0)

#define BW_REQUIRE(name, failure) \
    BW_LOOKUP(name); \
    __typeof__(bw_real_##name) target = __atomic_load_n(&bw_real_##name, __ATOMIC_ACQUIRE); \
    if (!target) { errno = ENOSYS; return (failure); }

static struct gr86_bw_page *bw_attach_writer(void) {
    struct gr86_bw_page *p;
    struct stat st;
    unsigned i;
    int fd = shm_open(GR86_BW_SHM, O_RDWR | O_CREAT, 0600);
    if (fd < 0) return NULL;
    if (fstat(fd, &st) ||
        (st.st_size ? st.st_size != (off_t)sizeof(*p) : ftruncate(fd, sizeof(*p)))) {
        close(fd);
        return NULL;
    }
    p = mmap(NULL, sizeof(*p), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) return NULL;
    if (GR86_BW_LOAD(p->ready) && GR86_BW_LOAD(p->ready) != GR86_BW_READY) {
        munmap(p, sizeof(*p));
        return NULL;
    }
    /* The stock process is a singleton. Preserve totals across its restart
     * and discard only pending markers from the previous process. */
    for (i = 0; i < GR86_BW_SLOTS; ++i) BW_SET(p->active[i], 0);
    BW_INC(p->starts);
    __atomic_store_n(&p->ready, GR86_BW_READY, __ATOMIC_RELEASE);
    return p;
}

__attribute__((constructor)) static void bw_setup(void) {
    int saved = errno;
    BW_LOOKUP(pipe);
    BW_LOOKUP(read);
    BW_LOOKUP(write);
    BW_LOOKUP(close);
    BW_LOOKUP(devctlv);
    __atomic_store_n(&bw_page, bw_attach_writer(), __ATOMIC_RELEASE);
    errno = saved;
}

static inline struct bw_call bw_begin(enum gr86_bw_kind kind) {
    struct bw_call call = {0};
    struct gr86_bw_page *p = __atomic_load_n(&bw_page, __ATOMIC_ACQUIRE);
    int saved = errno;
    if (p && kind < BW_COUNT) {
        if (gr86_bw_clock(&call.start)) {
            unsigned i;
            uint64_t stamp = ((uint64_t)call.start << 32) | ((unsigned)kind + 1u);
            call.stats = &p->stats[kind];
            if (!BW_INC(call.stats->started)) BW_SET(call.stats->first_ms, call.start);
            for (i = 0; i < GR86_BW_SLOTS; ++i) {
                uint64_t vacant = 0;
                if (!GR86_BW_LOAD(p->active[i]) &&
                    __atomic_compare_exchange_n(&p->active[i], &vacant, stamp, 0,
                                                __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                    call.slot = &p->active[i];
                    break;
                }
            }
            if (!call.slot) BW_INC(p->slot_misses);
        } else {
            BW_INC(p->clock_errors);
        }
    }
    errno = saved;
    return call;
}

static inline void bw_finish(struct bw_call call, int error) {
    struct gr86_bw_stat *s = call.stats;
    uint32_t end;
    int saved = errno;
    if (!s) return;
    if (gr86_bw_clock(&end) && (end - call.start) <= INT32_MAX) {
        uint32_t elapsed = end - call.start;
        uint32_t prev = GR86_BW_LOAD(s->last_ms);
        uint64_t high = GR86_BW_LOAD(s->longest);
        uint64_t sample = ((uint64_t)elapsed << 32) | call.start;
        if (elapsed >= GR86_BW_SLOW_MS) BW_INC(s->slow);
        while (prev < end && !__atomic_compare_exchange_n(&s->last_ms, &prev, end, 0,
                                                          __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
        while ((high >> 32) < elapsed &&
               !__atomic_compare_exchange_n(&s->longest, &high, sample, 0,
                                             __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    } else {
        BW_INC(bw_page->clock_errors);
    }
    if (error == EAGAIN || error == EWOULDBLOCK) BW_INC(s->again);
    else if (error) BW_INC(s->failed);
    if (call.slot) BW_SET(*call.slot, 0);
    __atomic_fetch_add(&s->done, 1u, __ATOMIC_RELEASE);
    errno = saved;
}

/* 16414 imports pipe once for the Boost.Asio interrupter. Track successful
 * returned ends privately, removing the tag before close can recycle it. */
int pipe(int pair[2]) {
    BW_REQUIRE(pipe, -1);
    struct bw_call call = bw_begin(BW_PIPE_CREATE);
    int rc = target(pair);
    if (rc == 0) {
        unsigned i;
        for (i = 0; i < 2; ++i) {
            unsigned fd = (unsigned)pair[i];
            if (fd < BW_ENDS) BW_SET(bw_end[fd], i + 1u);
            else if (call.stats) BW_INC(bw_page->untracked);
        }
    }
    bw_finish(call, rc < 0 ? errno : 0);
    return rc;
}

ssize_t read(int fd, void *buffer, size_t size) {
    BW_REQUIRE(read, -1);
    if ((unsigned)fd >= BW_ENDS || GR86_BW_LOAD(bw_end[fd]) != 1 || size != 1024)
        return target(fd, buffer, size);
    struct bw_call call = bw_begin(BW_PIPE_READ);
    ssize_t rc = target(fd, buffer, size);
    bw_finish(call, rc < 0 ? errno : 0);
    return rc;
}

ssize_t write(int fd, const void *buffer, size_t size) {
    BW_REQUIRE(write, -1);
    if ((unsigned)fd >= BW_ENDS || GR86_BW_LOAD(bw_end[fd]) != 2 || size != 1)
        return target(fd, buffer, size);
    struct bw_call call = bw_begin(BW_PIPE_WRITE);
    ssize_t rc = target(fd, buffer, size);
    bw_finish(call, rc < 0 ? errno : 0);
    return rc;
}

int close(int fd) {
    BW_REQUIRE(close, -1);
    if ((unsigned)fd >= BW_ENDS || !GR86_BW_LOAD(bw_end[fd])) return target(fd);
    BW_SET(bw_end[fd], 0);
    struct bw_call call = bw_begin(BW_PIPE_CLOSE);
    int rc = target(fd);
    bw_finish(call, rc < 0 ? errno : 0);
    return rc;
}

/* Exact command classes from the A14 16414 service-bus stubs. Leave every
 * other command untouched. Neither vector, its base nor its length is read. */
static inline enum gr86_bw_kind bw_classify(int command) {
    switch ((uint32_t)command) {
    case 0x80180101u: case 0x80100102u: case 0x80180103u: return BW_BUS_REGISTER;
    case 0x80080104u: case 0x80080105u: return BW_BUS_UNREGISTER;
    case 0x80180106u: return BW_BUS_SEND;
    case 0x80180107u: return BW_BUS_SET;
    case 0xc0200109u: case 0x8020010au: return BW_BUS_RECEIVE;
    case 0xc010010bu: return BW_BUS_CONTROL;
    default: return BW_COUNT;
    }
}

int devctlv(int fd, int command, int nsend, int nreply,
            const iov_t *send, const iov_t *reply, int *info) {
    BW_REQUIRE(devctlv, ENOSYS);
    enum gr86_bw_kind kind = bw_classify(command);
    if (kind == BW_COUNT) return target(fd, command, nsend, nreply, send, reply, info);
    struct bw_call call = bw_begin(kind);
    int rc = target(fd, command, nsend, nreply, send, reply, info);
    bw_finish(call, rc);
    return rc;
}
