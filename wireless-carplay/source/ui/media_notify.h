#ifndef GR86_MEDIA_NOTIFY_H
#define GR86_MEDIA_NOTIFY_H
#include "wire.h"
#include <poll.h>
static int gr86_media_fd = -1;
static inline bool gr86_media_revoked(void)
{
    struct pollfd p = {gr86_media_fd, POLLIN, 0};
    return p.fd >= 0 && poll(&p, 1, 0) > 0;
}
/* Lifetime channel, including owner crashes. No synthetic start on CREATE,
 * association or acknowledgement. AP owner calls on the aggregate edge. */
static inline void gr86_media_notify(bool active)
{
    if (!active) {
        if (gr86_media_fd >= 0)
            close(gr86_media_fd);
        gr86_media_fd = -1;
    } else if (gr86_media_fd < 0) {
        int fd = ui_socket(UI_SOCKET, false);
        if (fd >= 0 && ui_peer(fd))
            gr86_media_fd = fd;
        else if (fd >= 0)
            close(fd);
    }
}
#endif
