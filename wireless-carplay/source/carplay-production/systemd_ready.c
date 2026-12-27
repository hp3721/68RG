#define _GNU_SOURCE
#include "systemd_ready.h"
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

bool gr86_systemd_ready(void)
{
    const char *name = getenv("NOTIFY_SOCKET");
    if (!name || !*name)
        return true;
    size_t length = strlen(name);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (length >= sizeof address.sun_path)
        return false;
    if (name[0] == '@') {
        if (length < 2)
            return false;
        memcpy(address.sun_path + 1, name + 1, length - 1);
    } else {
        if (name[0] != '/')
            return false;
        memcpy(address.sun_path, name, length + 1);
    }
    socklen_t size =
        (socklen_t)(offsetof(struct sockaddr_un, sun_path) + length + (name[0] == '@' ? 0 : 1));
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    static const char message[] = "READY=1";
    bool sent = sendto(fd, message, sizeof message - 1, MSG_NOSIGNAL,
                       (const struct sockaddr *)&address, size) == (ssize_t)(sizeof message - 1);
    close(fd);
    return sent;
}
