#define _GNU_SOURCE
#include "endpoint.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <sys/epoll.h>
#include <pthread.h>
#include <stdlib.h>

/* Observe only carplayd's own successful registration. No discovery from
 * remote peers, no copied key material, no network connection to the port. */
static bool parse_txt(struct receiver_info *out, uint16_t port, const uint8_t *p, size_t n)
{
    *out = (struct receiver_info){.port = port};
    if (!p || n > 65535)
        return false;
    while (n) {
        size_t len = *p++;
        n--;
        if (len > n)
            return false;
        const char *names[] = {"deviceid=", "pi=", "srcvers="};
        char *dst[] = {out->device, out->pi, out->version};
        size_t limit[] = {sizeof out->device, sizeof out->pi, sizeof out->version};
        for (unsigned i = 0; i < 3; i++) {
            size_t prefix = strlen(names[i]);
            if (len < prefix || strncasecmp((const char *)p, names[i], prefix))
                continue;
            if (*dst[i] || len == prefix || len - prefix >= limit[i] || memchr(p, 0, len))
                return false;
            memcpy(dst[i], p + prefix, len - prefix);
        }
        n -= len;
        p += len;
    }
    return receiver_valid(out);
}

/* Confirm a listener in this process. A wired-only or loopback listener
 * cannot authorize a wireless offer. */
static bool listening(uint16_t port)
{
    DIR *dir = opendir("/proc/self/fd");
    if (!dir)
        return false;
    struct dirent *e;
    bool found = false;
    while ((e = readdir(dir))) {
        if (e->d_name[0] == '.')
            continue;
        int fd = atoi(e->d_name), on = 0;
        socklen_t len = sizeof on;
        if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &on, &len) || !on)
            continue;
        struct sockaddr_storage a;
        len = sizeof a;
        if (getsockname(fd, (void *)&a, &len))
            continue;
        if (a.ss_family == AF_INET) {
            struct sockaddr_in *in = (void *)&a;
            found = ntohs(in->sin_port) == port &&
                    (in->sin_addr.s_addr == INADDR_ANY || ntohl(in->sin_addr.s_addr) == 0x0a000001);
        } else if (a.ss_family == AF_INET6) {
            struct sockaddr_in6 *in = (void *)&a;
            len = sizeof on;
            found = ntohs(in->sin6_port) == port && IN6_IS_ADDR_UNSPECIFIED(&in->sin6_addr) &&
                    !getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, &len) && !on;
        }
        if (found)
            break;
    }
    closedir(dir);
    return found;
}

static pthread_mutex_t guard = PTHREAD_MUTEX_INITIALIZER;
static void *service;
static uint16_t saved_port;
static struct receiver_info current;
static int listener = -1, client = -1;
/* A poll on listener itself can keep its abstract name bound after
 * shutdown/close. Only the epoll descriptor crosses the mutex boundary.
 * A single worker sleeps on the empty set between advertisements. */
static int monitor = -1;
static uint64_t publication;
static void drop_client(void)
{
    if (client >= 0) {
        shutdown(client, SHUT_RDWR);
        close(client);
        client = -1;
    }
}
static void *serve_receiver(void *unused)
{
    (void)unused;
    for (;;) {
        struct epoll_event event;
        int n = epoll_wait(monitor, &event, 1, -1);
        if (n < 0 && errno == EINTR)
            continue;
        pthread_mutex_lock(&guard);
        int fd = listener;
        if (n < 0) {
            if (fd >= 0) {
                close(fd);
                listener = -1;
            }
            drop_client();
            close(monitor);
            monitor = -1;
            pthread_mutex_unlock(&guard);
            return NULL;
        }
        if (fd >= 0 && n == 1 && event.data.u64 == publication) {
            if (event.events & (EPOLLHUP | EPOLLERR)) {
                close(fd);
                listener = -1;
                drop_client();
                pthread_mutex_unlock(&guard);
                continue;
            }
            int c = accept4(fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (c >= 0) {
                if (gr86_peer_identity(c, GR86_PEER_CARPLAY_OWNER) && listening(current.port) &&
                    send(c, &current, sizeof current, MSG_NOSIGNAL) == sizeof current) {
                    drop_client();
                    client = c;
                } else
                    close(c);
            }
        }
        pthread_mutex_unlock(&guard);
    }
}
static void revoke_endpoint(void)
{
    drop_client();
    if (listener >= 0) {
        if (monitor >= 0)
            epoll_ctl(monitor, EPOLL_CTL_DEL, listener, NULL);
        shutdown(listener, SHUT_RDWR);
        close(listener);
        listener = -1;
    }
    memset(&current, 0, sizeof current);
}
static void publish(uint16_t size, const void *txt)
{
    struct receiver_info r;
    if (!parse_txt(&r, saved_port, txt, size) || !listening(saved_port)) {
        revoke_endpoint();
        return;
    }
    if (listener >= 0 && !memcmp(&r, &current, sizeof r))
        return;
    drop_client();
    current = r;
    if (listener >= 0)
        return;
    listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listener < 0 || bind(listener, (const void *)&receiver_addr, RECEIVER_LEN) ||
        listen(listener, 8)) {
        revoke_endpoint();
        return;
    }
    if (monitor < 0) {
        pthread_t tid;
        monitor = epoll_create1(EPOLL_CLOEXEC);
        if (monitor < 0) {
            revoke_endpoint();
            return;
        }
        if (pthread_create(&tid, NULL, serve_receiver, NULL)) {
            close(monitor);
            monitor = -1;
            revoke_endpoint();
            return;
        }
        pthread_detach(tid);
    }
    struct epoll_event event = {.events = EPOLLIN, .data.u64 = ++publication};
    if (epoll_ctl(monitor, EPOLL_CTL_ADD, listener, &event))
        revoke_endpoint();
}
#define EXPORT __attribute__((visibility("default")))
typedef void (*reg_cb)(void *, uint32_t, int32_t, const char *, const char *, const char *, void *);
EXPORT int32_t DNSServiceRegister(void **ref, uint32_t flags, uint32_t idx, const char *name,
                                  const char *type, const char *domain, const char *host,
                                  uint16_t port, uint16_t n, const void *txt, reg_cb cb, void *ctx)
{
    __typeof__(&DNSServiceRegister) real = dlsym(RTLD_NEXT, "DNSServiceRegister");
    if (!real)
        return -65537;
    int32_t rc = real(ref, flags, idx, name, type, domain, host, port, n, txt, cb, ctx);
    int saved = errno;
    if (!rc && ref && *ref && type &&
        (!strcmp(type, "_airplay._tcp") || !strcmp(type, "_airplay._tcp."))) {
        pthread_mutex_lock(&guard);
        if (service != *ref)
            revoke_endpoint();
        service = *ref;
        saved_port = ntohs(port);
        publish(n, txt);
        pthread_mutex_unlock(&guard);
    }
    errno = saved;
    return rc;
}
EXPORT int32_t DNSServiceUpdateRecord(void *ref, void *record, uint32_t flags, uint16_t n,
                                      const void *txt, uint32_t ttl)
{
    __typeof__(&DNSServiceUpdateRecord) real = dlsym(RTLD_NEXT, "DNSServiceUpdateRecord");
    if (!real)
        return -65537;
    int32_t rc = real(ref, record, flags, n, txt, ttl);
    int saved = errno;
    if (!record && ref) {
        pthread_mutex_lock(&guard);
        if (ref == service) {
            if (rc)
                revoke_endpoint();
            else
                publish(n, txt);
        }
        pthread_mutex_unlock(&guard);
    }
    errno = saved;
    return rc;
}
EXPORT void DNSServiceRefDeallocate(void *ref)
{
    __typeof__(&DNSServiceRefDeallocate) real = dlsym(RTLD_NEXT, "DNSServiceRefDeallocate");
    int saved = errno;
    pthread_mutex_lock(&guard);
    if (ref && ref == service) {
        revoke_endpoint();
        service = NULL;
    }
    pthread_mutex_unlock(&guard);
    errno = saved;
    if (real)
        real(ref);
}
