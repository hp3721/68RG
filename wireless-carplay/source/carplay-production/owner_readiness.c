/* Physical A14 player readiness provider. The two owners bind their local
 * sockets only while their stock iAP2 callback route and AP backend are
 * available. A missing or unexpected owner leaves registration byte-for-byte
 * stock. This is capability readiness, not authorization to send credentials. */
#define _GNU_SOURCE
#include "owner_capability.h"
#include "peer_identity.h"
#include "physical_paths.h"
#include "../carplay-session/credential_link.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static bool running_as(const char *expected)
{
    char name[128];
    size_t length = strlen(expected);
    ssize_t actual = readlink("/proc/self/exe", name, sizeof name);
    return actual == (ssize_t)length && !memcmp(name, expected, length);
}

static bool owner_at(const char *socket_name, int socket_type, gr86_peer_role role)
{
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    size_t length = strlen(socket_name);
    if (!length || length + 1 > sizeof address.sun_path)
        return false;
    memcpy(address.sun_path + 1, socket_name, length + 1);
    int fd = socket(AF_UNIX, socket_type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return false;
    bool ok = false;
    if (!connect(fd, (const struct sockaddr *)&address,
                 offsetof(struct sockaddr_un, sun_path) + length + 1)) {
        ok = gr86_peer_identity(fd, role);
    }
    close(fd);
    return ok;
}

bool gr86_read_registration_readiness(gr86_registration_readiness *out)
{
    if (!out || !running_as("/bin/iPodPlayerCore.out") ||
        !owner_at(CP_PROJECTION_READY_SOCKET, SOCK_STREAM, GR86_PEER_CARPLAY_OWNER) ||
        !owner_at(CP_AP_READY_SOCKET, SOCK_STREAM, GR86_PEER_AP_OWNER))
        return false;
    *out = (gr86_registration_readiness){.ap_start_available = true,
                                         .callbacks_installed = true,
                                         .wifi_reply_available = true,
                                         .wireless_id = 0x1234};
    return true;
}
