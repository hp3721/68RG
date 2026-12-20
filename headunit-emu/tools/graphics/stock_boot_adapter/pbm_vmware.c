/* A14 emulator board description for the unmodified QNX process monitor.
 * Two or three GPU command prefixes differ. These were checked against
 * the real processes in running helper v60b. Keep every watchdog and all
 * timings. The host compares the entire table with the A14 board module.
 * This file has no monitor code and never runs on the head unit. */
#include <stddef.h>
#include <stdint.h>

struct entry {
    char command[512];
    int64_t seconds, nanoseconds;
    int32_t initial_pid;
    uint32_t reserved;
};
typedef char check_size[sizeof(struct entry) == 536 ? 1 : -1];
typedef char check_state[offsetof(struct entry, initial_pid) == 528 ? 1 : -1];

const char manifestType[] = "GR86 A14 emulator board, VMware SVGA";
const uint32_t restorationInterval = 100000, restorationCount = 10;
const uint32_t monitorPoll = 100, monitorLimit = 45000;
const int64_t monitorInterval[2] = { 0, 500000000 };
struct entry manifestArray[] = {
    { "gpu_drv", 2, 0, -1, 0 },
    { "devc-serpci vid=0x8086,did=0x5abc,pci=0,dma -u3 -e -b921600 -c58982400/16 -I4096", 2, 0, -1, 0 },
    { "pps", 2, 0, -1, 0 },
    { "gpuhighpri1 -c /dev/shmem/loaderfat/vmware/graphics-dual.conf", 2, 0, -1, 0 },
#if GR86_NATIVE_NAMES
    { "gpuhighpri3", 2, 0, -1, 0 },
#else
    { "/usr/local/base/usr/bin/gpuhighpri3", 2, 0, -1, 0 },
#endif
    { "devc-metermid", 2, 0, -1, 0 },
    { "MeterCore", 2, 0, -1, 0 },
    { "cam", 6, 0, -1, 0 }
};
const uint32_t manifestSize = sizeof(manifestArray) / sizeof(manifestArray[0]);
