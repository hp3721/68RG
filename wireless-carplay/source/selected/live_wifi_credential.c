#define _GNU_SOURCE
#include "trace.h"
#include "live_wifi_credential.h"
#include "wifi.h"
#include "session_start.h"
#include "credential_link.h"
#include "physical_paths.h"
#include "peer_identity.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

extern int iAP2ServiceSendMessageToDevice(void *, const uint8_t *, uint32_t, uint32_t);

enum {
    CREDENTIAL_PORT = 7083,
    REQUEST_BYTES = CP_CREDENTIAL_REQUEST_BYTES,
    RESPONSE_BYTES = CP_CREDENTIAL_RESPONSE_BYTES,
    ACK_BYTES = CP_CREDENTIAL_ACK_BYTES,
    RESPONSE_MAX = CP_CREDENTIAL_RESPONSE_MAX
};

static void clear_bytes(void *ptr, size_t n)
{
    volatile uint8_t *bytes = ptr;
    while (n--)
        *bytes++ = 0;
}

static bool physical_owner(int fd)
{
    return gr86_peer_identity(fd, GR86_PEER_AP_OWNER);
}

static bool selected(const live_wifi_observer *observer)
{
    if (!observer || !observer->broker || !observer->device || !observer->acknowledged ||
        !wifi_pending(observer) || (observer->requests != 1 && !start_pending(observer)) ||
        !observer->broker->connected || observer->broker->pending ||
        observer->broker->route != observer->local_id)
        return false;
    struct pollfd pending = {observer->broker->fd, POLLIN, 0};
    return poll(&pending, 1, 0) == 0;
}

static bool valid_response(const uint8_t *response, uint32_t selected_id, const uint8_t peer[6],
                           const uint8_t nonce[16], uint64_t expected_generation,
                           uint64_t *generation)
{
    uint32_t reply_id = 0;
    uint64_t reply_generation = 0;
    memcpy(&reply_id, response + 8, 4);
    memcpy(&reply_generation, response + 18, 8);
    if (memcmp(response, "G86W", 4) || response[4] != 1 || response[5] != 2 || response[6] != 0 ||
        !response[7] || response[7] > 196 || reply_id != selected_id ||
        memcmp(response + 12, peer, 6) || !reply_generation ||
        (expected_generation && reply_generation != expected_generation) ||
        memcmp(response + 26, nonce, 16) || !response[42] || response[42] > 32 ||
        response[43] < 8 || response[43] > 63 || response[44] || response[45])
        return false;
    *generation = reply_generation;
    return true;
}

/* Inspect the stock encoder's output in memory, without logging fields.
 * Compare against this exact AP generation's validated snapshot. */
static bool frame_matches(const cp_wifi_ap *ap, const uint8_t *frame, size_t n)
{
    if (n < 6 || n > CP_WIFI_FRAME_MAX || frame[0] != '@' || frame[1] != '@' || frame[2] ||
        frame[3] != n || frame[4] != 0x57 || frame[5] != 3)
        return false;
    const uint8_t security = 2;
    const void *values[] = {NULL, ap->ssid, ap->passphrase, &security, &ap->channel};
    const size_t lengths[] = {0, strlen(ap->ssid) + 1, strlen(ap->passphrase) + 1, 1, 1};
    unsigned seen = 0;
    for (size_t pos = 6; pos < n;) {
        if (n - pos < 4)
            return false;
        unsigned len = 256u * frame[pos] + frame[pos + 1],
                 id = 256u * frame[pos + 2] + frame[pos + 3];
        if (id < 1 || id > 4 || (seen & (1u << id)) || len > n - pos || len != 4 + lengths[id] ||
            memcmp(frame + pos + 4, values[id], lengths[id]))
            return false;
        seen |= 1u << id;
        pos += len;
    }
    return seen == 30;
}

void wifi_claim_close(wifi_claim *c)
{
    if (c->fd >= 0)
        close(c->fd);
    clear_bytes(c, sizeof *c);
    c->fd = -1;
}

bool wifi_claim_begin(wifi_claim *c, const live_wifi_observer *o, const uint8_t peer[6],
                      uint64_t now)
{
    if (c->fd >= 0 || !now || !selected(o))
        return false;
    static const struct sockaddr_un address = {.sun_family = AF_UNIX,
                                               .sun_path = "\0" CP_CREDENTIAL_SOCKET};
    c->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (c->fd < 0 ||
        connect(c->fd, (const struct sockaddr *)&address,
                offsetof(struct sockaddr_un, sun_path) + sizeof(CP_CREDENTIAL_SOCKET)) ||
        !physical_owner(c->fd))
        goto failed;
    int source = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (source < 0)
        goto failed;
    ssize_t n = read(source, c->request + 18, 16);
    close(source);
    if (n != 16)
        goto failed;
    memcpy(c->request, "G86W", 4);
    c->request[4] = 1;
    c->request[5] = o->ap_generation ? 4 : 1;
    memcpy(c->request + 8, &o->local_id, 4);
    memcpy(c->request + 12, peer, 6);
    c->phase = CLAIM_REQUEST;
    c->length = sizeof c->request;
    c->deadline = now + 50000;
    selected_event("5703", "claim_begin", o->ap_generation != 0, o->availability);
    return true;
failed:
    wifi_claim_close(c);
    return false;
}

/* Dispatch only after the route, broker and lease have been serviced.
 * A pending higher-priority event defers submission to the outer loop. */
static bool submit_snapshot(wifi_claim *c, live_wifi_observer *o, const uint8_t peer[6],
                            int control, int lease)
{
    struct pollfd check[] = {{control, POLLIN, 0},
                             {lease, POLLIN, 0},
                             {o->broker->fd, POLLIN, 0},
                             {o->guard_fd, POLLIN, 0}};
    if (o->guard_fd < 0)
        return false;
    int ready = poll(check, sizeof check / sizeof check[0], 0);
    if (ready)
        return ready > 0;
    uint8_t *r = c->response;
    uint64_t gen = 0;
    if (!wifi_pending(o) ||
        !valid_response(r, o->local_id, peer, c->request + 18, o->ap_generation, &gen))
        return false;
    cp_wifi_ap ap = {.generation = gen, .channel = r[7]};
    memcpy(ap.ssid, r + RESPONSE_BYTES, r[42]);
    memcpy(ap.passphrase, r + RESPONSE_BYTES + r[42], r[43]);
    /* A separate AP claim and local acknowledgement for each message.
     * A pending 5702 always wins over 4300, including during AP startup. */
    bool start = o->request_seq == o->submitted_seq;
    const char *stage = start ? "4301" : "5703";
    uint8_t frame[320] = {0};
    size_t length = 0;
    bool valid;
    if (start) {
        length = start_frame(&ap, &o->receiver, o->local_bt, frame, sizeof frame);
        valid = length && start_pending(o);
    } else
        valid = cp_wifi_encode_ap(&ap, frame, sizeof frame, &length) &&
                frame_matches(&ap, frame, length);
    clear_bytes(&ap, sizeof ap);
    bool ok = false;
    if (valid) {
        struct pollfd endpoint = {o->endpoint_fd, POLLIN, 0};
        if (start && poll(&endpoint, 1, 0) != 0) {
            clear_bytes(frame, sizeof frame);
            return false;
        }
        int pending = poll(check, sizeof check / sizeof check[0], 0);
        if (pending > 0)
            ok = true; /* defer, retaining the complete body */
        else if (!pending) {
            selected_event(stage, "frame_verified", length, o->ap_generation != 0);
            int rc = iAP2ServiceSendMessageToDevice(o->device, frame, (uint32_t)length, 0);
            selected_event(stage, "stock_send_result", rc, !start && o->delivered);
            if (!rc) {
                if (start)
                    o->start_sent = true;
                else {
                    o->submitted_seq = o->request_seq;
                    o->delivered = true;
                    o->repeat_pending = false;
                }
                o->ap_generation = gen;
                memcpy(c->ack, "G86W", 4);
                c->ack[4] = 1;
                c->ack[5] = 3;
                memcpy(c->ack + 7, &o->local_id, 4);
                memcpy(c->ack + 11, c->request + 18, 16);
                clear_bytes(c->response, sizeof c->response);
                c->phase = CLAIM_ACK;
                c->offset = 0;
                c->length = sizeof c->ack;
                ok = true;
            }
        }
    } else
        selected_event(stage, "frame_mismatch", 0, 0);
    clear_bytes(frame, sizeof frame);
    return ok;
}

bool wifi_claim_step(wifi_claim *c, live_wifi_observer *o, const uint8_t peer[6], int control,
                     int lease)
{
    if (c->fd < 0 || o->suppressed || (c->phase != CLAIM_ACK && !wifi_pending(o)))
        return false;
    bool writing = wifi_interest(c) == POLLOUT;
    uint8_t *buf = c->phase == CLAIM_REQUEST ? c->request
                   : c->phase == CLAIM_ACK   ? c->ack
                                             : c->response;
    if (c->offset < c->length) {
        size_t left = c->length - c->offset;
        ssize_t n = writing ? send(c->fd, buf + c->offset, left, MSG_NOSIGNAL | MSG_DONTWAIT)
                            : recv(c->fd, buf + c->offset, left, MSG_DONTWAIT);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            return true;
        if (n <= 0)
            return false;
        c->offset += (size_t)n;
        if (c->offset < c->length)
            return true;
    }
    switch (c->phase) {
        case CLAIM_REQUEST:
            c->phase = CLAIM_HEADER;
            c->offset = 0;
            c->length = RESPONSE_BYTES;
            return true;
        case CLAIM_HEADER: {
            uint64_t gen;
            if (!valid_response(c->response, o->local_id, peer, c->request + 18, o->ap_generation,
                                &gen))
                return false;
            c->phase = CLAIM_BODY;
            c->length += c->response[42] + c->response[43];
            selected_event("5703", "ap_snapshot", o->availability, 0);
            return c->length <= sizeof c->response;
        }
        case CLAIM_BODY:
            return submit_snapshot(c, o, peer, control, lease);
        case CLAIM_ACK:
            wifi_claim_close(c);
            selected_event("5703", "exchange_end", 6, 1);
            return true;
        default:
            return false;
    }
}
