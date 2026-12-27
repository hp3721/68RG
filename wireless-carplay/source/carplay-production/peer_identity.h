#ifndef GR86_CARPLAY_PEER_IDENTITY_H
#define GR86_CARPLAY_PEER_IDENTITY_H

/* /proc/PID/exe requires ptrace permission across service users and for a
 * non-dumpable root owner. Identify peers by kernel SO_PEERCRED plus the
 * systemd-managed service cgroup instead. No service receives CAP_SYS_PTRACE.
 * A mismatch is a closed capability gate, never permission to use the radio. */

#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

typedef enum {
    GR86_PEER_TEL,
    GR86_PEER_AP_OWNER,
    GR86_PEER_CARPLAY_OWNER,
    GR86_PEER_RECEIVER
} gr86_peer_role;

static inline bool gr86_peer_read(pid_t pid, const char *name, char *out, size_t capacity)
{
    char path[64];
    int length = snprintf(path, sizeof path, "/proc/%ld/%s", (long)pid, name);
    if (length <= 0 || (size_t)length >= sizeof path || capacity < 2)
        return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;
    ssize_t count = read(fd, out, capacity - 1);
    int result = close(fd);
    if (count <= 0 || (size_t)count >= capacity - 1 || result)
        return false;
    out[count] = 0;
    return true;
}

static inline bool gr86_peer_service(const char *cgroups, const char *unit)
{
    char expected[96];
    int length = snprintf(expected, sizeof expected, "/system.slice/%s", unit);
    if (length <= 0 || (size_t)length >= sizeof expected)
        return false;
    const char *line = cgroups;
    while (*line) {
        const char *end = strchr(line, '\n');
        if (!end)
            return false;
        const char *first = memchr(line, ':', (size_t)(end - line));
        const char *second = first ? memchr(first + 1, ':', (size_t)(end - first - 1)) : NULL;
        if (second) {
            bool hierarchy = (first == line + 1 && line[0] == '0' && second == first + 1) ||
                             ((size_t)(second - first - 1) == sizeof "name=systemd" - 1 &&
                              !memcmp(first + 1, "name=systemd", sizeof "name=systemd" - 1));
            const char *service = second + 1;
            if (hierarchy && end - service == length && !memcmp(service, expected, (size_t)length))
                return true;
        }
        line = end + 1;
    }
    return false;
}

static inline bool gr86_peer_identity(int fd, gr86_peer_role role)
{
    struct ucred peer = {0};
    socklen_t size = sizeof peer;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) || size != sizeof peer ||
        peer.pid <= 1)
        return false;
    const char *unit;
    if (role == GR86_PEER_TEL) {
        if (peer.uid != 7000 || peer.gid != 7000)
            return false;
        unit = "tel.service";
        char comm[32];
        if (!gr86_peer_read(peer.pid, "comm", comm, sizeof comm) || strcmp(comm, "proc_tel\n"))
            return false;
    } else if (role == GR86_PEER_AP_OWNER) {
        if (peer.uid != 0 || peer.gid != 0)
            return false;
        unit = "gr86-ap-owner.service";
    } else if (role == GR86_PEER_CARPLAY_OWNER) {
        if (peer.uid != 0 || peer.gid != 0)
            return false;
        unit = "gr86-carplay-owner.service";
    } else if (role == GR86_PEER_RECEIVER) {
        if (peer.uid != 0)
            return false;
        unit = "carplay.service";
        char comm[32];
        if (!gr86_peer_read(peer.pid, "comm", comm, sizeof comm) || strcmp(comm, "carplayd\n"))
            return false;
    } else
        return false;
    char cgroups[4096];
    return gr86_peer_read(peer.pid, "cgroup", cgroups, sizeof cgroups) &&
           gr86_peer_service(cgroups, unit);
}

#endif
