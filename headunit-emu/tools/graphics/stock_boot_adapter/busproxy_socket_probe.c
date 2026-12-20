/* Passive, emulator-only stock BusProxy socket boundary trace.
 * The exact-argv wrapper preloads this only into the unmodified BusProxy ELF.
 * No packet bytes or addresses are logged, and all calls forward unchanged.
 */
#define _QNX_SOURCE 1
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

static unsigned observations;
static void trace(const char *format, ...) {
    char line[192];
    va_list args;
    int fd, length, saved = errno;
    if (__sync_fetch_and_add(&observations, 1) >= 512) return;
    va_start(args, format);
    length = vsnprintf(line, sizeof(line), format, args);
    va_end(args);
    if (length > 0 && (size_t)length < sizeof(line)) {
        fd = open("/dev/shmem/platform/gr86_busproxy_socket.log",
                  O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (fd >= 0) {
            (void)write(fd, line, (size_t)length);
            (void)close(fd);
        }
    }
    errno = saved;
}

static unsigned port_of(const struct sockaddr *address, socklen_t length) {
    if (!address || length < sizeof(struct sockaddr_in) ||
        address->sa_family != AF_INET) return 0;
    return ntohs(((const struct sockaddr_in *)address)->sin_port);
}

int bind(int fd, const struct sockaddr *address, socklen_t length) {
    static int (*real_call)(int, const struct sockaddr *, socklen_t);
    int result, saved;
    if (!real_call) real_call = dlsym(RTLD_NEXT, "bind");
    if (!real_call) { errno = ENOSYS; return -1; }
    result = real_call(fd, address, length); saved = errno;
    trace("GR86_BP_SOCKET op=bind fd=%d port=%u result=%d errno=%d\n",
          fd, port_of(address, length), result, result < 0 ? saved : 0);
    errno = saved; return result;
}

int listen(int fd, int backlog) {
    static int (*real_call)(int, int);
    int result, saved;
    if (!real_call) real_call = dlsym(RTLD_NEXT, "listen");
    if (!real_call) { errno = ENOSYS; return -1; }
    result = real_call(fd, backlog); saved = errno;
    trace("GR86_BP_SOCKET op=listen fd=%d backlog=%d result=%d errno=%d\n",
          fd, backlog, result, result < 0 ? saved : 0);
    errno = saved; return result;
}

ssize_t recvfrom(int fd, void *buffer, size_t length, int flags,
                 struct sockaddr *address, socklen_t *address_length) {
    static ssize_t (*real_call)(int, void *, size_t, int,
                                struct sockaddr *, socklen_t *);
    ssize_t result;
    int saved;
    if (!real_call) real_call = dlsym(RTLD_NEXT, "recvfrom");
    if (!real_call) { errno = ENOSYS; return -1; }
    result = real_call(fd, buffer, length, flags, address, address_length);
    saved = errno;
    if (result >= 0 || saved != EAGAIN)
        trace("GR86_BP_SOCKET op=recvfrom fd=%d bytes=%zd peer_port=%u result_errno=%d\n",
              fd, result, port_of(address, address_length ? *address_length : 0),
              result < 0 ? saved : 0);
    errno = saved; return result;
}

ssize_t recvmsg(int fd, struct msghdr *message, int flags) {
    static ssize_t (*real_call)(int, struct msghdr *, int);
    ssize_t result;
    int saved;
    if (!real_call) real_call = dlsym(RTLD_NEXT, "recvmsg");
    if (!real_call) { errno = ENOSYS; return -1; }
    result = real_call(fd, message, flags); saved = errno;
    if (result >= 0 || saved != EAGAIN)
        trace("GR86_BP_SOCKET op=recvmsg fd=%d bytes=%zd peer_port=%u result_errno=%d\n",
              fd, result, message ? port_of(message->msg_name,
              message->msg_namelen) : 0, result < 0 ? saved : 0);
    errno = saved; return result;
}

ssize_t sendto(int fd, const void *buffer, size_t length, int flags,
               const struct sockaddr *address, socklen_t address_length) {
    static ssize_t (*real_call)(int, const void *, size_t, int,
                                const struct sockaddr *, socklen_t);
    ssize_t result;
    int saved;
    if (!real_call) real_call = dlsym(RTLD_NEXT, "sendto");
    if (!real_call) { errno = ENOSYS; return -1; }
    result = real_call(fd, buffer, length, flags, address, address_length);
    saved = errno;
    trace("GR86_BP_SOCKET op=sendto fd=%d requested=%zu bytes=%zd peer_port=%u result_errno=%d\n",
          fd, length, result, port_of(address, address_length),
          result < 0 ? saved : 0);
    errno = saved; return result;
}

ssize_t sendmsg(int fd, const struct msghdr *message, int flags) {
    static ssize_t (*real_call)(int, const struct msghdr *, int);
    ssize_t result;
    int saved;
    size_t requested = 0;
    int i;
    if (!real_call) real_call = dlsym(RTLD_NEXT, "sendmsg");
    if (!real_call) { errno = ENOSYS; return -1; }
    if (message && message->msg_iov)
        for (i = 0; i < message->msg_iovlen && i < 16; ++i)
            requested += message->msg_iov[i].iov_len;
    result = real_call(fd, message, flags); saved = errno;
    trace("GR86_BP_SOCKET op=sendmsg fd=%d requested_first16=%zu bytes=%zd peer_port=%u result_errno=%d\n",
          fd, requested, result,
          message ? port_of(message->msg_name, message->msg_namelen) : 0,
          result < 0 ? saved : 0);
    errno = saved; return result;
}

ssize_t send(int fd, const void *buffer, size_t length, int flags) {
    static ssize_t (*real_call)(int, const void *, size_t, int);
    ssize_t result;
    int saved;
    if (!real_call) real_call = dlsym(RTLD_NEXT, "send");
    if (!real_call) { errno = ENOSYS; return -1; }
    result = real_call(fd, buffer, length, flags); saved = errno;
    trace("GR86_BP_SOCKET op=send fd=%d requested=%zu bytes=%zd result_errno=%d\n",
          fd, length, result, result < 0 ? saved : 0);
    errno = saved; return result;
}
