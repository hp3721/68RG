/* A14 paired QNX WindowRouter only. One immutable history per guest boot.
 * No strings, status IDs, app identities, arguments or pointers cross the
 * process boundary. A failed attempt describes the proposed vector only. */
#ifndef GR86_ROUTER_STATUS_H
#define GR86_ROUTER_STATUS_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define GR86_RS_SHM "/gr86-router-status-v2"
#define GR86_RS_FORMAT UINT64_C(0x4752383652530002)
#define GR86_RS_SLOTS 511u
#define GR86_RS_OK 0x08000000u
#define GR86_RS_VALID 0x10000000u
#define GR86_RS_BITS 0x1fffffffu
#define GR86_RS_MODES 9u
/* Record the factory center, meter and touch participants independently. */
static const unsigned gr86_rs_modes[GR86_RS_MODES] = {3, 5, 9, 1, 2, 4, 6, 7, 8};

/* Each slot is committed by one atomic store. Upper 32 bits are guest
 * monotonic ms. Nine 3-bit fields represent the A14 modes listed above.
 * State 0 denotes absence in a complete vector. Zero slot means unused. */
struct gr86_router_status_page {
    uint64_t format;
    uint64_t slots[GR86_RS_SLOTS];
};

#ifdef GR86_ROUTER_STATUS_READER
#include <stdio.h>

static inline const struct gr86_router_status_page *gr86_rs_attach(void) {
    const struct gr86_router_status_page *page = NULL;
    struct stat st;
    int fd = shm_open(GR86_RS_SHM, O_RDONLY, 0);
    if (fd < 0) return NULL;
    if (!fstat(fd, &st) && st.st_size == (off_t)sizeof(*page)) {
        void *ptr = mmap(NULL, sizeof(*page), PROT_READ, MAP_SHARED, fd, 0);
        if (ptr != MAP_FAILED) {
            page = ptr;
            if (__atomic_load_n(&page->format, __ATOMIC_ACQUIRE) != GR86_RS_FORMAT) {
                munmap(ptr, sizeof(*page));
                page = NULL;
            }
        }
    }
    close(fd);
    return page;
}

/* Call from one periodic sampler. Bound serial work even after a late attach.
 * A dispatch outcome applies to the whole vector. Show a changed outcome
 * even when the mode stayed put, including a retried removal. */
static inline void gr86_router_status_sample(void) {
    static const struct gr86_router_status_page *page;
    static unsigned cursor, previous, committed;
    unsigned budget = 8;
    int saved = errno;
    if (!page) page = gr86_rs_attach();
    while (page && cursor < GR86_RS_SLOTS && budget--) {
        uint64_t entry = __atomic_load_n(&page->slots[cursor], __ATOMIC_ACQUIRE);
        unsigned value = (uint32_t)entry;
        unsigned i, ok = !!(value & GR86_RS_OK);
        if (!entry) break;
        ++cursor;
        if (!(value & GR86_RS_VALID) || (value & ~GR86_RS_BITS)) continue;
        for (i = 0; i < GR86_RS_MODES; ++i)
            if (((value >> (3 * i)) & 7u) > 4) break;
        if (i != GR86_RS_MODES) continue;
        for (i = 0; i < GR86_RS_MODES; ++i) {
            unsigned shift = 3 * i, state = (value >> shift) & 7u;
            unsigned prior = (previous >> shift) & 7u;
            unsigned active = (committed >> shift) & 7u;
            if (state != prior || ((state || active) && ((previous ^ value) & GR86_RS_OK)))
                printf("GR86_ROUTER_STATUS ms=%u mode=%u state=%u ok=%u\n",
                       (unsigned)(entry >> 32), gr86_rs_modes[i], state, ok);
        }
        previous = value;
        if (ok) committed = value;
    }
    errno = saved;
}
#endif
#endif
