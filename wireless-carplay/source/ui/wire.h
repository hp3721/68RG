#ifndef GR86_WIRE_H
#define GR86_WIRE_H
#include <errno.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "../receiver/peer_identity.h"
#include "phone_id.h"
struct ui_identity {
    uint64_t serial;
    char usb[41];
    unsigned char reserved[7];
};

/* One private socket per selected route. A delayed response cannot cross
 * connections. The optional AP label cannot grant a route. */
enum { UI_ROUTE_FORMAT = 31 };
struct ui_request {
    uint64_t serial;
    uint8_t remote[6], version, reserved;
};
_Static_assert(sizeof(struct ui_request) == 16, "route ABI");
enum ui_message {
    UI_DISPLAYED = 'V',
    UI_PAUSED = 'P',
    UI_ALLOWED = 'A',
    UI_DENIED = 'D',
    UI_FAILED = 'F'
};
#define UI_SOCKET "gr86.carplay.ui"
#define UI_CALLBACK "gr86.carplay.authenticated-route"
static inline int ui_socket(const char *name, bool server)
{
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    size_t n = strlen(name);
    if (!n || n >= sizeof a.sun_path)
        return -1;
    memcpy(a.sun_path + 1, name, n);
    socklen_t len = offsetof(struct sockaddr_un, sun_path) + n + 1;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    if (server ? (bind(fd, (void *)&a, len) || listen(fd, 8)) : connect(fd, (void *)&a, len)) {
        close(fd);
        return -1;
    }
    return fd;
}
static inline bool ui_peer(int fd)
{
    struct ucred p = {0};
    socklen_t n = sizeof p;
    char groups[4096], comm[32];
    return !getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &p, &n) && n == sizeof p && p.pid > 1 &&
           p.uid == 7000 && p.gid == 7000 && gr86_peer_read(p.pid, "comm", comm, sizeof comm) &&
           !strcmp(comm, "carplay_ps\n") &&
           gr86_peer_read(p.pid, "cgroup", groups, sizeof groups) &&
           gr86_peer_service(groups, "carplay_ps.service");
}
#define UI_OWNER(fd, role) gr86_peer_identity(fd, role)
#endif
