#ifndef GR86_UI_ROUTE_H
#define GR86_UI_ROUTE_H
#include "wire.h"
/* Bind first. Either UI startup or the authenticated route can happen first.
 * The empty connect is only a wakeup. The reverse link must prove its role. */
static int ui_begin(void)
{
    int listener = ui_socket(UI_CALLBACK, true);
    if (listener >= 0) {
        int wake = ui_socket(UI_SOCKET, false);
        if (wake >= 0)
            close(wake);
    }
    return listener;
}
static int ui_accept(int listener, const uint8_t remote[6], uint64_t serial)
{
    int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (fd < 0)
        return -1;
    struct ui_request q = {.serial = serial, .version = UI_ROUTE_FORMAT};
    memcpy(q.remote, remote, sizeof q.remote);
    if (!ui_peer(fd) || send(fd, &q, sizeof q, MSG_NOSIGNAL) != sizeof q) {
        close(fd);
        return -1;
    }
    return fd;
}
#endif
