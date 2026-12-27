/* Stage-only, read-only check for the current SPNM process's DLT startup event.
 * Pin the observed ECU format. Never print a payload or consult a device. */
#define _GNU_SOURCE
#include <sys/stat.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

extern int __fxstat(int, int, struct stat *); /* target x86-64 glibc 2.24 */
#define DLT_DIRECTORY "/log/dlt"
typedef unsigned char byte;
static uint32_t le(const byte *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint32_t be(const byte *p)
{
    return (uint32_t)p[3] | (uint32_t)p[2] << 8 | (uint32_t)p[1] << 16 | (uint32_t)p[0] << 24;
}
static const byte event[] = "A\003SPNM2NPB"
                            "\x43\0\0\0"; /* first argument is the PID */
static const byte started[] = "\0\002\0\0\021\0libprcmbridge : \0"
                              "\0\002\0\0\010\0started";
static int match(const byte *buf, size_t n, uint32_t pid, int64_t start, int64_t now,
                 int64_t origin)
{
    const size_t length = 50 + sizeof(started);
    for (size_t i = 0; i + length <= n; i++) {
        const byte *h = buf + i;
        if (h[0] != 'D' || memcmp(h, "DLT\001", 4) || h[16] != 0x3d ||
            16u + 256u * h[18] + h[19] != length || memcmp(h + 32, event, sizeof(event) - 1) ||
            be(h + 24) != pid || le(h + 46) != pid || memcmp(h + 50, started, sizeof(started)))
            continue;
        int64_t ts = (int64_t)be(h + 28) * 100;
        int64_t epoch = (int64_t)le(h + 4) * 1000000 + le(h + 8);
        if (le(h + 8) < 1000000 && ts >= start && ts <= now &&
            llabs(epoch - ts - origin) <= 2000000)
            return 1;
    }
    return 0;
}
static int64_t micros(clockid_t id)
{
    struct timespec ts;
    if (clock_gettime(id, &ts))
        exit(2);
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}
static int64_t positive(const char *s)
{
    char *end;
    errno = 0;
    long long x = strtoll(s, &end, 10);
    if (errno || *end || x <= 0)
        exit(2);
    return x;
}
int main(int argc, char **argv)
{
    if (argc != 3)
        return 2;
    int64_t pid = positive(argv[1]), start = positive(argv[2]);
    int64_t now = micros(CLOCK_MONOTONIC), origin = micros(CLOCK_REALTIME) - now;
    if (pid > INT32_MAX || start > now || now >= 429496729600LL)
        return 2;
    DIR *d = opendir(DLT_DIRECTORY);
    if (!d)
        return 2;
    unsigned files = 0;
    static byte buf[524288];
    struct dirent *ent;
    int found = 0;
    while (!found && (ent = readdir(d))) {
        const char *s = ent->d_name;
        if (strncmp(s, "DN_NWMNG.", 9))
            continue;
        size_t digits = strspn(s + 9, "0123456789");
        if (!digits || strcmp(s + 9 + digits, ".dlt"))
            continue;
        if (++files > 128)
            break;
        int fd = openat(dirfd(d), s, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0)
            continue;
        struct stat st;
        if (!__fxstat(1, fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 &&
            st.st_size <= (off_t)sizeof(buf) && st.st_mtime >= origin / 1000000 - 2) {
            ssize_t n = read(fd, buf, (size_t)st.st_size);
            if (n == st.st_size)
                found = match(buf, (size_t)n, (uint32_t)pid, start, now, origin);
        }
        close(fd);
    }
    closedir(d);
    if (!found)
        fprintf(stderr, "SPNM start unconfirmed for this boot and PID\n");
    return found ? 0 : 2;
}
