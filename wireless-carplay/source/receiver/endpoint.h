#ifndef GR86_ENDPOINT_H
#define GR86_ENDPOINT_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "peer_identity.h"

/* Only public Bonjour fields. Connect to the receiver, never to a network
 * announcer. The accepted socket is the lifetime of this advertisement. */
struct receiver_info {
    uint16_t port;
    char device[18], pi[37], version[32];
};
static const struct sockaddr_un receiver_addr = {.sun_family = AF_UNIX,
                                                 .sun_path = "\0gr86.airplay.endpoint"};
#define RECEIVER_LEN (offsetof(struct sockaddr_un, sun_path) + sizeof("gr86.airplay.endpoint"))
static inline int receiver_open(void)
{
    int fd = socket(AF_UNIX, SOCK_CLOEXEC | SOCK_NONBLOCK | SOCK_SEQPACKET, 0);
    if (fd >= 0 && (!connect(fd, (const void *)&receiver_addr, RECEIVER_LEN)) &&
        gr86_peer_identity(fd, GR86_PEER_RECEIVER))
        return fd;
    if (fd >= 0)
        close(fd);
    return -1;
}
static inline bool receiver_valid(const struct receiver_info *r)
{
    if (!r->port || strnlen(r->device, sizeof r->device) != 17 ||
        strnlen(r->pi, sizeof r->pi) != 36 || !r->version[0] ||
        !memchr(r->version, 0, sizeof r->version))
        return false;
    const char *hex = "0123456789abcdefABCDEF";
    for (int i = 0; i < 17; i++)
        if (i % 3 == 2 ? r->device[i] != ':' : !strchr(hex, r->device[i]))
            return false;
    for (int i = 0; i < 36; i++)
        if ((i == 8 || i == 13 || i == 18 || i == 23) ? r->pi[i] != '-' : !strchr(hex, r->pi[i]))
            return false;
    if (strspn(r->version, "0123456789.") != strlen(r->version) || r->version[0] == '.' ||
        strstr(r->version, "..") || r->version[strlen(r->version) - 1] == '.')
        return false;
    return strcmp(r->device, "00:00:00:00:00:00") && strcasecmp(r->device, "ff:ff:ff:ff:ff:ff") &&
           strcmp(r->pi, "00000000-0000-0000-0000-000000000000");
}
#endif
