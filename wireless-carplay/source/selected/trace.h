#ifndef GR86_TRACE
#define GR86_TRACE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
/* Static event names and scalar outcomes only. Never log device fields. */
static inline void selected_event(const char *stage, const char *event, long a, long b)
{
    int saved = errno;
    const char *path = "/data/gr86-carplay/selected.log";
    int fd = open(path, O_WRONLY | O_CLOEXEC | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd >= 0) {
        struct timespec ts;
        off_t pos = lseek(fd, 0, SEEK_END);
        if (pos >= 0 && (pos < 65536 || ftruncate(fd, 0) == 0) &&
            !clock_gettime(CLOCK_MONOTONIC, &ts))
            dprintf(fd, "[%ld.%06ld] %s %s a=%ld b=%ld\n", ts.tv_sec, ts.tv_nsec / 1000, stage,
                    event, a, b);
        close(fd);
    }
    errno = saved;
}
#endif
