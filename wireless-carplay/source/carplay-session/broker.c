/* A14 Linux guest only. Scope is the device-independent iAP2 client lifetime.
 * Link against the pinned interface and guest libc. One client per process. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/ioctl.h>
#include <poll.h>
#include "phone.h"

typedef struct {
    int (*connected)(void *, const void *);
    void (*disconnected)(void *, uint32_t);
    void (*other[3])(void);
} callbacks;
typedef struct {
    uint32_t pid;
    char name[64];
} identity;
_Static_assert(sizeof(callbacks) == 40 && sizeof(identity) == 68, "wrong guest ABI");
extern void *iAP2ServiceInitialize(const callbacks *, const identity *);
extern void iAP2ServiceDeinitialize(void **);

static int connected(int fd, pid_t expected)
{
    struct sockaddr_un peer = {0};
    struct ucred creds = {0};
    int type = 0;
    socklen_t n = sizeof type;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n) || type != SOCK_SEQPACKET)
        return 0;
    n = sizeof peer;
    if (getpeername(fd, (struct sockaddr *)&peer, &n) || peer.sun_family != AF_UNIX ||
        strncmp(peer.sun_path, "/tmp/iAP2_Server", sizeof peer.sun_path))
        return 0;
    n = sizeof creds;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &creds, &n) || creds.pid != expected)
        return 0;
    /* Let the real broker drain the registration. No messages are injected. */
    for (int i = 0; i < 40; i++) {
        struct pollfd p = {fd, 0, 0};
        int queued = -1;
        if (poll(&p, 1, 50) != 0 || ioctl(fd, TIOCOUTQ, &queued))
            return 0;
        if (!queued)
            return 1;
    }
    return 0;
}

bool cp_broker_open(cp_broker *b, pid_t expected)
{
    if (b->ctx || b->fd != -1 || expected < 0)
        return false;
    callbacks cb = {.connected = cp_broker_devices, .disconnected = cp_phone_disconnected};
    identity id = {.pid = (uint32_t)getpid()};
    snprintf(id.name, sizeof id.name, "gr86-carplay-lab-%u", id.pid);
    b->ctx = iAP2ServiceInitialize(&cb, &id);
    if (b->ctx)
        memcpy(&b->fd, b->ctx, sizeof b->fd);
    b->connected = b->fd >= 0 && expected > 0 && connected(b->fd, expected);
    return b->connected;
}

void cp_broker_cancel_link(cp_broker *b, uint64_t connection)
{
    if (b && b->last_connection == connection) {
        b->expected_generation = 0;
        memset(b->remote, 0, sizeof b->remote);
    }
}

static bool idle(const cp_broker *b)
{
    if (!b || !b->connected || b->fd < 0 || !b->ctx || b->pending)
        return false;
    int fd;
    memcpy(&fd, b->ctx, sizeof fd);
    struct pollfd p = {fd, POLLIN, 0};
    return fd == b->fd && poll(&p, 1, 0) == 0;
}

bool cp_broker_expect_link(cp_broker *b, uint64_t connection, const uint8_t local[6],
                           const uint8_t remote[6])
{
    if (!b || !connection || connection <= b->last_connection)
        return false;
    /* A competing add invalidates both candidates. Do not guess which
     * device a pending service list belongs to. */
    bool overlap = b->expected_generation != 0;
    cp_broker_cancel_link(b, b->last_connection);
    b->last_connection = connection;
    if (overlap || !idle(b) || b->route || b->generation == UINT64_MAX || !cp_bt_valid(local) ||
        !cp_bt_valid(remote) || !memcmp(local, remote, 6))
        return false;
    memcpy(b->remote, remote, sizeof b->remote);
    b->expected_generation = b->generation + 1;
    return true;
}

bool cp_broker_claim_registration(cp_broker *b, uint64_t connection)
{
    if (!connection || !idle(b) || b->route || connection != b->last_connection ||
        connection == b->claimed_connection || b->generation == UINT64_MAX ||
        b->expected_generation != b->generation + 1)
        return false;
    b->claimed_connection = connection;
    return true;
}

bool cp_broker_matches_link(const cp_broker *b, uint64_t connection, uint32_t route,
                            const uint8_t remote[6])
{
    return connection && route && idle(b) && b->route == route &&
           b->last_connection == connection && b->expected_generation &&
           b->generation == b->expected_generation && cp_bt_valid(remote) &&
           !memcmp(b->remote, remote, 6);
}

bool cp_broker_reprove_refresh(cp_broker *b, uint64_t connection, uint32_t route,
                               const uint8_t remote[6], uint64_t previous_generation)
{
    /* A refresh has already invalidated the previous reservation. Only a
     * caller that witnessed the immediately preceding valid generation may
     * restore it, and only while the new unique route is still idle. */
    if (!b || !connection || !route || !cp_bt_valid(remote) || previous_generation == UINT64_MAX ||
        b->generation != previous_generation + 1 || b->last_connection != connection ||
        b->expected_generation || b->route != route || !idle(b))
        return false;
    memcpy(b->remote, remote, sizeof b->remote);
    b->expected_generation = b->generation;
    return cp_broker_matches_link(b, connection, route, remote);
}

bool cp_broker_close(cp_broker *b)
{
    bool closed = b->fd < 0 || close(b->fd) == 0;
    b->fd = -1;
    b->connected = false;
    cp_broker_cancel_link(b, b->last_connection);
    b->route = 0;
    b->pending = false;
    if (b->ctx)
        iAP2ServiceDeinitialize(&b->ctx);
    return closed && !b->ctx;
}

cp_action cp_broker_loss(cp_broker *b, cp_session *s, uint64_t token, uint64_t peer)
{
    struct pollfd p = {b->fd, 0, 0};
    if (poll(&p, 1, 0) != 1 || !(p.revents & (POLLHUP | POLLERR | POLLNVAL)))
        return CP_NONE;
    b->connected = false;
    cp_broker_cancel_link(b, b->last_connection);
    b->route = 0;
    b->pending = false;
    /* An active projection may have already handed off Bluetooth to Wi-Fi.
     * Let the projection session, not broker lifetime, decide when to end it. */
    if (cp_state(s) == CP_ACTIVE)
        return CP_NONE;
    return cp_handle(s, token, peer, CP_FAILED);
}

/* The stock callback borrows a process-global buffer with no length
 * argument. Inspect the packet length before dispatch, and only consume the
 * list synchronously while this client has exclusive use of that buffer. */
enum { LIST_STRIDE = 0x218, LIST_HEADER = 16, SERVICE_LIMIT = 0x10400 };
typedef struct {
    void *context;
    uint32_t count, selected;
    bool called;
    bool bluetooth_absent;
} list_read;
static list_read *reading;
extern int iAP2ServiceHandleEvents(void *);

int cp_broker_devices(void *context, const void *list)
{
    list_read *r = reading;
    if (!r || r->context != context || !list || r->called)
        return -1;
    r->called = true;
    uint32_t count;
    memcpy(&count, list, sizeof count);
    if (count != r->count)
        return -1;
    const uint8_t *entries = (const uint8_t *)list + 4;
    /* Absence is stronger than failure to select: unknown transports, zero
     * IDs and duplicates must not turn an ambiguous list into a drain proof. */
    bool absent = true;
    for (uint32_t i = 0; i < count && absent; i++) {
        uint32_t id, kind;
        memcpy(&id, entries + i * LIST_STRIDE + 0x200, 4);
        memcpy(&kind, entries + i * LIST_STRIDE + 0x204, 4);
        if (!id || (kind != CP_IAP2_USB_HOST && kind != CP_IAP2_USB_DEVICE &&
                    kind != CP_IAP2_OVER_CARPLAY)) {
            absent = false;
            break;
        }
        for (uint32_t j = 0; j < i; j++) {
            uint32_t prior;
            memcpy(&prior, entries + j * LIST_STRIDE + 0x200, 4);
            if (prior == id) {
                absent = false;
                break;
            }
        }
    }
    r->bluetooth_absent = absent;
    uint32_t candidate = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t id, kind;
        const uint8_t *entry = entries + i * LIST_STRIDE;
        memcpy(&id, entry + 0x200, sizeof id);
        memcpy(&kind, entry + 0x204, sizeof kind);
        if (!id)
            return 0;
        if (kind != CP_IAP2_BLUETOOTH)
            continue;
        if (candidate)
            return 0;
        candidate = id;
    }
    if (!candidate)
        return 0;
    /* Reject a local ID also assigned to another transport. */
    unsigned matches = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t id;
        memcpy(&id, entries + i * LIST_STRIDE + 0x200, sizeof id);
        matches += id == candidate;
    }
    if (matches == 1)
        r->selected = candidate;
    return 0;
}

/* Preserve the existing rule that a hangup wins over queued data. */
static int readable(int fd, cp_broker_notice_kind *kind)
{
    struct pollfd p = {fd, POLLIN, 0};
    int status = poll(&p, 1, 0);
    if (!status)
        return 0;
    if (status == 1 && p.revents == POLLIN)
        return 1;
    *kind = status == 1 && (p.revents & POLLHUP) ? CP_NOTICE_GONE : CP_NOTICE_UNKNOWN;
    return -1;
}

static cp_list_result receive_notice(cp_broker *b, cp_broker_notice_kind *kind, bool *empty_list,
                                     bool *bluetooth_absent)
{
    if (reading || !b->ctx || !b->connected || b->fd < 0)
        return CP_LIST_ERROR;
    int fd;
    memcpy(&fd, b->ctx, sizeof fd);
    if (fd != b->fd)
        return CP_LIST_ERROR;
    int status = readable(fd, kind);
    if (!status) {
        *kind = CP_NOTICE_IDLE;
        return CP_LIST_EMPTY;
    }
    if (status < 0)
        return CP_LIST_ERROR;
    uint32_t header[4] = {0};
    ssize_t n = recv(fd, header, sizeof header, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT);
    if (!n) {
        /* A zero-length SEQPACKET record alone is not proof of EOF. */
        struct pollfd p = {fd, POLLRDHUP, 0};
        if (poll(&p, 1, 0) == 1 && (p.revents & (POLLRDHUP | POLLHUP)))
            *kind = CP_NOTICE_GONE;
    }
    if (n < 12 || n > SERVICE_LIMIT)
        return CP_LIST_ERROR;
    if (header[0] == 1) {
        if (n < LIST_HEADER || header[2] != (uint32_t)n ||
            header[3] > (n - LIST_HEADER) / LIST_STRIDE || b->generation == UINT64_MAX)
            return CP_LIST_ERROR;
        list_read r = {.context = b->ctx, .count = header[3]};
        reading = &r;
        int handled = iAP2ServiceHandleEvents(b->ctx);
        reading = NULL;
        if (handled != n || !r.called)
            return CP_LIST_ERROR;
        b->generation++;
        b->route = r.selected;
        if (!b->route || b->generation != b->expected_generation)
            cp_broker_cancel_link(b, b->last_connection);
        b->pending = b->route != 0;
        *kind = CP_NOTICE_LIST;
        *empty_list = r.count == 0 && n == LIST_HEADER;
        *bluetooth_absent =
            r.bluetooth_absent && (uint32_t)n == LIST_HEADER + r.count * LIST_STRIDE;
    } else if (header[0] == 2 && n == 12) {
        if (iAP2ServiceHandleEvents(b->ctx) != n)
            return CP_LIST_ERROR;
        if (!b->route || !header[1] || header[1] == b->route) {
            cp_broker_cancel_link(b, b->last_connection);
            b->route = 0;
            b->pending = false;
        }
        *kind = CP_NOTICE_DETACH;
    } else if (header[0] == 7 && n == 0x110 && (!header[2] || header[2] == (uint32_t)n)) {
        /* DeviceState can leave the length word zero. Check the actual
         * record length. State is informational and never selects a peer. */
        if (iAP2ServiceHandleEvents(b->ctx) != n)
            return CP_LIST_ERROR;
        *kind = CP_NOTICE_STATE;
    } else
        return CP_LIST_ERROR;
    return CP_LIST_SKIP;
}

cp_list_result cp_broker_observe(cp_broker *b, uint32_t *candidate, cp_broker_notice *notice)
{
    if (notice)
        *notice = (cp_broker_notice){0};
    if (!candidate)
        return CP_LIST_ERROR;
    *candidate = 0;
    if (!b)
        return CP_LIST_ERROR;
    uint32_t previous = b->route;
    cp_broker_notice_kind kind = CP_NOTICE_UNKNOWN;
    bool empty_list = false, bluetooth_absent = false;
    cp_list_result result = receive_notice(b, &kind, &empty_list, &bluetooth_absent);
    if (result == CP_LIST_SKIP && b->pending) {
        /* Wait for queued events, including revocation. Retain the latest
         * unique route across informational notices and publish it once. */
        int status = readable(b->fd, &kind);
        if (!status) {
            b->pending = false;
            *candidate = b->route;
            result = CP_LIST_BLUETOOTH;
        }
        if (status < 0)
            result = CP_LIST_ERROR;
    }
    if (result == CP_LIST_ERROR) {
        cp_broker_cancel_link(b, b->last_connection);
        b->route = 0;
        b->pending = false;
    }
    if (notice) {
        notice->kind = kind;
        notice->generation = b->generation;
        notice->selected = b->route != 0;
        notice->cleared = previous && previous != b->route;
        notice->drained = result != CP_LIST_ERROR && idle(b);
        notice->empty_list = empty_list;
        notice->bluetooth_absent = result != CP_LIST_ERROR && bluetooth_absent;
    }
    return result;
}

cp_list_result cp_broker_next_bluetooth(cp_broker *b, uint32_t *candidate)
{
    return cp_broker_observe(b, candidate, NULL);
}

bool cp_broker_retained_after_skip(const cp_broker *b, uint64_t connection, uint32_t route,
                                   const uint8_t remote[6], uint64_t prior_generation)
{
    return b && b->ctx && b->fd >= 0 && b->connected && !b->pending && connection && route &&
           cp_bt_valid(remote) && b->route == route && b->last_connection == connection &&
           b->generation == prior_generation && b->expected_generation == prior_generation &&
           !memcmp(b->remote, remote, sizeof b->remote);
}
