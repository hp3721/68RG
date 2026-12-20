/* Bounded, read-only snapshot of stock router PPS state for the emulator.
 * Invoked once by the host observer at the first AIR TCP 65005 SYN.
 * Never opens the PPS control endpoint and never prints raw PPS payloads.
 */
#define _QNX_SOURCE 1
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void path_present(const char *label, const char *path) {
    struct stat st;
    int result = stat(path, &st);
    printf("GR86_ROUTER_PPS_PATH name=%s exists=%d errno=%d\n",
           label, result == 0, result == 0 ? 0 : errno);
}

static void mode_ids(const char *text) {
    const char *found = strstr(text, "currentModes");
    char ids[96];
    size_t used = 0;
    int count = 0;
    ids[0] = 0;
    if (found) {
        size_t remaining = strlen(found);
        const char *end = found + (remaining < 192 ? remaining : 192);
        const char *newline = memchr(found, '\n', (size_t)(end - found));
        if (newline) end = newline;
        for (const char *p = found + strlen("currentModes");
             p < end && *p && count < 8; ++p) {
            if (isdigit((unsigned char)*p) &&
                (p == found || !isdigit((unsigned char)p[-1]))) {
                const char *start = p;
                while (p < end && isdigit((unsigned char)*p)) ++p;
                size_t length = (size_t)(p - start);
                if (length <= 10 && used + length + 2 < sizeof(ids)) {
                    if (used) ids[used++] = ',';
                    memcpy(ids + used, start, length);
                    used += length;
                    ids[used] = 0;
                    ++count;
                }
                if (p >= end || !*p) break;
            }
        }
    }
    printf("GR86_ROUTER_PPS_CURRENT_MODES key_present=%d numeric_count=%d ids=%s\n",
           found != NULL, count, ids);
}

int main(void) {
    char data[4097];
    int fd, saved = 0;
    ssize_t length;
    struct pollfd ready;
    path_present("routercontroller", "/pps/routercontroller");
    path_present("router", "/pps/router");
    path_present("control", "/pps/routercontroller/control");
    path_present("state", "/pps/routercontroller/state");
    fd = open("/pps/routercontroller/state", O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        printf("GR86_ROUTER_PPS_STATE_READ bytes=-1 errno=%d\n", errno);
        return 0;
    }
    length = read(fd, data, sizeof(data) - 1);
    if (length < 0 && errno == EAGAIN) {
        ready.fd = fd;
        ready.events = POLLIN;
        ready.revents = 0;
        if (poll(&ready, 1, 200) > 0)
            length = read(fd, data, sizeof(data) - 1);
    }
    saved = length < 0 ? errno : 0;
    close(fd);
    printf("GR86_ROUTER_PPS_STATE_READ bytes=%ld errno=%d\n", (long)length, saved);
    if (length > 0) {
        data[length] = 0;
        mode_ids(data);
    }
    return 0;
}
