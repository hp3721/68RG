#define _GNU_SOURCE
#include "native_ap_selection.h"
#include "peer_identity.h"
#include "physical_paths.h"

#include <errno.h>
#include <poll.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static bool root_ap_owner(int fd)
{
    return gr86_peer_identity(fd, GR86_PEER_AP_OWNER);
}

int gr86_ap_select_begin(uint32_t local_id, const uint8_t remote[6], uint64_t link_serial,
                         const uint8_t local_bt[6])
{
    static const struct sockaddr_un address = {.sun_family = AF_UNIX,
                                               .sun_path = "\0" GR86_AP_SELECTION_SOCKET};
    static const uint8_t zero[6];
    if (!local_bt || !memcmp(local_bt, zero, 6) || !local_id || !link_serial || !remote ||
        !memcmp(remote, zero, sizeof zero))
        return -1;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    if (connect(fd, (const struct sockaddr *)&address,
                offsetof(struct sockaddr_un, sun_path) + sizeof GR86_AP_SELECTION_SOCKET) ||
        !root_ap_owner(fd))
        goto failed;
    gr86_ap_selection selection = {0};
    selection.magic = GR86_AP_SELECTION_MAGIC;
    selection.version = 2;
    memcpy(selection.local_bt, local_bt, 6);
    selection.command = 1;
    selection.local_id = local_id;
    selection.link_serial = link_serial;
    memcpy(selection.remote, remote, sizeof selection.remote);
    if (send(fd, &selection, sizeof selection, MSG_NOSIGNAL) != (ssize_t)sizeof selection)
        goto failed;
    return fd;
failed:
    close(fd);
    return -1;
}

int gr86_ap_select_ack(int fd)
{
    uint8_t accepted = 0;
    ssize_t count = recv(fd, &accepted, sizeof accepted, MSG_TRUNC | MSG_DONTWAIT);
    if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return 0;
    return count == 1 && accepted == 1 ? 1 : -1;
}
