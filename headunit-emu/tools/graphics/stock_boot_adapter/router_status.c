/* Passive A14 x86-64 observation. Link with windowrouter_spawn_probe.c in
 * the existing WindowRouter-only preload. The spawn probe clears LD_PRELOAD.
 * No child hooks, readiness messages, argument rewrites or extra threads. */
#define _QNX_SOURCE 1
#ifndef __QNXNTO__
#define _GNU_SOURCE 1
#endif
#include "router_status.h"
#include <dlfcn.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>

#define RS_SYMBOL \
    "_ZN8nativesc16routercontroller31RouterApplicationServiceService10_AppStatusclERKNSt3__16vectorINS_24routerapplicationservice7_StatusENS3_9allocatorIS6_EEEE"
#define RS_STRIDE 40u
#define RS_MAX_ITEMS 16u

_Static_assert(sizeof(uintptr_t) == 8, "A14 QNX x86-64 vector ABI required");
_Static_assert(sizeof(struct gr86_router_status_page) == 4096, "one RAM page");
_Static_assert(__atomic_always_lock_free(8, 0), "atomic A14 snapshots required");

typedef bool (*rs_publish_fn)(void *, const void *);
static rs_publish_fn rs_real;
static struct gr86_router_status_page *rs_page;
static unsigned rs_cursor;

static rs_publish_fn rs_resolve(void) {
    rs_publish_fn target = __atomic_load_n(&rs_real, __ATOMIC_ACQUIRE);
    if (!target) {
        int saved = errno;
        target = dlsym(RTLD_NEXT, RS_SYMBOL);
        if (target) __atomic_store_n(&rs_real, target, __ATOMIC_RELEASE);
        errno = saved;
    }
    return target;
}

/* Keep the bounded history across a stock process restart. Never resize or
 * reset an existing object. Any observation failure leaves dispatch alone. */
static struct gr86_router_status_page *rs_attach_writer(void) {
    struct gr86_router_status_page *page;
    struct stat st;
    int fd = shm_open(GR86_RS_SHM, O_RDWR | O_CREAT | O_EXCL, 0600);
    int fresh = fd >= 0;
    if (!fresh && errno == EEXIST) fd = shm_open(GR86_RS_SHM, O_RDWR, 0);
    if (fd < 0) return NULL;
    if ((fresh && ftruncate(fd, sizeof(*page))) ||
        fstat(fd, &st) || st.st_size != (off_t)sizeof(*page)) {
        close(fd);
        return NULL;
    }
    page = mmap(NULL, sizeof(*page), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (page == MAP_FAILED) return NULL;
    if (fresh) __atomic_store_n(&page->format, GR86_RS_FORMAT, __ATOMIC_RELEASE);
    else if (__atomic_load_n(&page->format, __ATOMIC_ACQUIRE) != GR86_RS_FORMAT) {
        munmap(page, sizeof(*page));
        return NULL;
    }
    return page;
}

__attribute__((constructor)) static void rs_setup(void) {
    int saved = errno;
    if (rs_resolve())
        __atomic_store_n(&rs_page, rs_attach_writer(), __ATOMIC_RELEASE);
    errno = saved;
}

/* Only the original, caller-owned libc++ vector and its initialized numeric
 * fields are examined. Avoid aliasing C++ objects as local C structures.
 * 0x92930 in windowrouter and 0x84c8 in WindowProxy use 0x28-byte records. */
static unsigned rs_snapshot(const void *vector) {
    uintptr_t bounds[3], pos;
    unsigned packed = GR86_RS_VALID;
    if (!vector || ((uintptr_t)vector & 7u)) return 0;
    memcpy(bounds, vector, sizeof(bounds));
    if ((bounds[0] & 7u) || (!bounds[0] && bounds[2]) ||
        bounds[0] > bounds[1] || bounds[1] > bounds[2] ||
        bounds[1] - bounds[0] > RS_STRIDE * RS_MAX_ITEMS ||
        (bounds[1] - bounds[0]) % RS_STRIDE ||
        (bounds[2] - bounds[0]) % RS_STRIDE) return 0;
    for (pos = bounds[0]; pos < bounds[1]; pos += RS_STRIDE) {
        uint32_t mode, state;
        unsigned shift;
        memcpy(&mode, (const void *)(pos + 4), sizeof(mode));
        for (shift = 0; shift < GR86_RS_MODES * 3; shift += 3)
            if (mode == gr86_rs_modes[shift / 3]) break;
        if (shift == GR86_RS_MODES * 3) continue;
        memcpy(&state, (const void *)pos, sizeof(state));
        if (state < 1 || state > 4 || (packed & (7u << shift))) return 0;
        packed |= state << shift;
    }
    return packed;
}

/* Slots never wrap or change. CAS commits a complete snapshot at once,
 * without a lock or a hole if a writer exits. The cursor is only a hint. */
static void rs_record(struct gr86_router_status_page *page, unsigned bits) {
    unsigned i = __atomic_load_n(&rs_cursor, __ATOMIC_RELAXED);
    struct timespec now;
    uint64_t entry;
    if (i == GR86_RS_SLOTS || clock_gettime(CLOCK_MONOTONIC, &now)) return;
    entry = ((uint64_t)now.tv_sec * 1000u + now.tv_nsec / 1000000) << 32;
    entry |= bits;
    for (; i < GR86_RS_SLOTS; ++i) {
        uint64_t empty = 0;
        if (__atomic_load_n(&page->slots[i], __ATOMIC_ACQUIRE)) continue;
        if (i && (uint32_t)__atomic_load_n(&page->slots[i - 1], __ATOMIC_ACQUIRE) == bits)
            break;
        if (__atomic_compare_exchange_n(&page->slots[i], &empty, entry, 0,
                                        __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            ++i;
            break;
        }
    }
    __atomic_store_n(&rs_cursor, i, __ATOMIC_RELAXED);
}

bool gr86_rs_publish(void *, const void *) __asm__(RS_SYMBOL);
bool gr86_rs_publish(void *operation, const void *vector) {
    rs_publish_fn target = rs_resolve();
    struct gr86_router_status_page *page = __atomic_load_n(&rs_page, __ATOMIC_ACQUIRE);
    unsigned bits;
    bool result;
    if (!target) { errno = ENOSYS; return false; }
    bits = page ? rs_snapshot(vector) : 0;
    result = target(operation, vector);
    if (bits) {
        int saved = errno;
        rs_record(page, bits | (result ? GR86_RS_OK : 0u));
        errno = saved;
    }
    return result;
}
