#ifndef WLAN_RECOVERY_H
#define WLAN_RECOVERY_H
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#define fdstat(fd, p) syscall(SYS_fstat, fd, p)
#define atstat(dir, n, p, f) syscall(SYS_newfstatat, dir, n, p, f)
#define RUN "/run/gr86-wlan"
#define STORE "/data/gr86-wlan-crashes"
#define DLT "/log/dlt"
#define XCD "/var/log"
enum phase { HOLD = 1, REQUEST, RESTORED, FAILED };
struct ticket {
    uint64_t id, since, deadline, phase;
};
static inline uint64_t micros(clockid_t id)
{
    struct timespec ts;
    if (clock_gettime(id, &ts))
        return 0;
    return (uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}
#endif
