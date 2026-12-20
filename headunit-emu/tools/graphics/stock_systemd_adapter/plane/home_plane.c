/* Optional Linux QEMU display tap. Link wrappers leave the compositor and
 * VGA backend intact. Only the guest writes this 4 MiB ivshmem-plain BAR.
 * The host supplies a fresh, versioned header before each cold boot. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#if !defined(__x86_64__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "This diagnostic uses the A14 x86-64 little-endian pixel layout"
#endif

#ifndef GR86_PLANE_PCI_DIR
#define GR86_PLANE_PCI_DIR "/sys/bus/pci/devices/0000:00:1b.0"
#endif

enum { WIDTH = 1600, HEIGHT = 480, ROW = WIDTH * 4, BAR_BYTES = 4 * 1024 * 1024 };

struct plane {
    char magic[8];
    uint32_t width, height, stride;
    char format[4];
    uint64_t sequence, monotonic_ns;
    uint8_t reserved[24];
    uint8_t pixels[HEIGHT][ROW];
};
_Static_assert(offsetof(struct plane, sequence) == 24, "sequence offset");
_Static_assert(offsetof(struct plane, pixels) == 64, "header length");
_Static_assert(sizeof(struct plane) <= BAR_BYTES, "plane fits in BAR2");

static struct plane *plane;
static uint64_t sequence;

extern int __real_gr86_vga_open(void);
extern void __real_gr86_vga_draw(const void *, size_t, int, int);
extern void __real_gr86_vga_close(void);

/* PCI 1af4:1110 rev 1, class 0500, memory space enabled. Use only the
 * dedicated slot and host signature. Never change PCI configuration. */
static struct plane *open_plane(void)
{
    uint8_t pci[12];
    int fd = open(GR86_PLANE_PCI_DIR "/config", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    ssize_t n = read(fd, pci, sizeof pci);
    close(fd);
    if (n != sizeof pci || pci[0] != 0xf4 || pci[1] != 0x1a ||
        pci[2] != 0x10 || pci[3] != 0x11 || !(pci[4] & 2) ||
        pci[8] != 1 || pci[10] != 0 || pci[11] != 5) return NULL;

    fd = open(GR86_PLANE_PCI_DIR "/resource2", O_RDWR | O_CLOEXEC | O_SYNC);
    if (fd < 0) return NULL;
    void *map = MAP_FAILED;
    if (lseek(fd, 0, SEEK_END) == BAR_BYTES)
        map = mmap(NULL, BAR_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return NULL;
    struct plane *p = map;
    if (memcmp(p->magic, "GR86PLN1", 8) || p->width != WIDTH ||
        p->height != HEIGHT || p->stride != ROW || memcmp(p->format, "BGRx", 4)) {
        munmap(map, BAR_BYTES);
        return NULL;
    }
    /* A restarted compositor must not make the previous frame look new. */
    sequence = __atomic_load_n(&p->sequence, __ATOMIC_RELAXED) & ~UINT64_C(1);
    __atomic_store_n(&p->sequence, sequence + 1, __ATOMIC_RELEASE);
    return p;
}

int __wrap_gr86_vga_open(void)
{
    int rc = __real_gr86_vga_open();
    const char *enable = getenv("GR86_QEMU_HOME_PLANE");
    if (!rc && !plane && enable && !strcmp(enable, "1")) {
        plane = open_plane();
        fprintf(stderr, "GR86 Linux outer plane ready=%d\n", plane != NULL);
    }
    return rc;
}

void __wrap_gr86_vga_draw(const void *pixels, size_t stride, int width, int height)
{
    __real_gr86_vga_draw(pixels, stride, width, height);
    if (!plane || !pixels || width != WIDTH || height != HEIGHT || stride < ROW ||
        stride > (SIZE_MAX - ROW) / (HEIGHT - 1)) return;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return;

    /* One writer. Odd while copying, even when complete. The input remains
     * inside wl_shm_buffer_begin_access/end_access and precedes VGA cropping. */
    __atomic_store_n(&plane->sequence, sequence + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    plane->monotonic_ns = (uint64_t)now.tv_sec * 1000000000u + (uint64_t)now.tv_nsec;
    if (stride == ROW)
        memcpy(plane->pixels, pixels, sizeof plane->pixels);
    else
        for (size_t y = 0; y < HEIGHT; ++y)
            memcpy(plane->pixels[y], (const uint8_t *)pixels + y * stride, ROW);
    sequence += 2;
    if (!sequence) sequence = 2;
    __atomic_store_n(&plane->sequence, sequence, __ATOMIC_RELEASE);
}

void __wrap_gr86_vga_close(void)
{
    if (plane) {
        __atomic_store_n(&plane->sequence, sequence + 1, __ATOMIC_RELEASE);
        munmap(plane, BAR_BYTES);
        plane = NULL;
    }
    __real_gr86_vga_close();
}
