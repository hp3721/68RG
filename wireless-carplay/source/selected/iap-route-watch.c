/* Single-threaded, event-driven observer of the selected phone.
 * Never select an existing entry retrospectively. If the service queued a
 * list before we could reserve its next generation, report "late". */
#define _GNU_SOURCE
#include "iap-route.h"
#include "iap-route-watch.h"
#include "peer_identity.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void release(gr86_route *r, const char *reason)
{
    if (r->serial)
        cp_broker_cancel_link(r->broker, r->serial);
    r->serial = 0;
    r->candidate = 0;
    r->submitted = r->matched = false;
    r->pre_match_drain = r->draining = r->waiting_withdraw = r->waiting_broker = false;
    memset(r->remote, 0, sizeof r->remote);
    memset(r->local_bt, 0, sizeof r->local_bt);
    if (reason)
        r->report(reason);
}

void gr86_route_close(gr86_route *r)
{
    release(r, NULL);
    if (r->input.fd >= 0)
        close(r->input.fd);
    r->input.fd = -1;
}

static void retire(gr86_route *r, const char *reason)
{
    gr86_route_close(r);
    r->report(reason);
}

void gr86_route_open(gr86_route *r, cp_broker *broker, void (*report)(const char *))
{
    *r = (gr86_route){
        .broker = broker, .report = report, .input = {.fd = -1, .events = POLLIN | POLLRDHUP}};
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    r->input.fd = fd;
    if (fd < 0 || bind(fd, (const struct sockaddr *)&gr86_local, GR86_NAME_LEN) || listen(fd, 1))
        retire(r, "unknown");
    else
        r->report("ready");
}

static bool from_telephone(int fd)
{
    return gr86_peer_identity(fd, GR86_PEER_TEL);
}

static void lifetime(const gr86_route *r, const char *state)
{
    if (r->lifetime_fd > 0)
        dprintf(r->lifetime_fd, "GR86_IAP_LIFETIME ordinal=%" PRIu64 " state=%s\n", r->ordinal,
                state);
}

/* Both the client and the projection loop dispatch through this observer.
 * The last withdrawal can race a queued ADD or a new broker record even
 * after an idle broker snapshot. Never announce an idle gap between them. */
static void check_drain(gr86_route *r)
{
    if (!r->draining || r->waiting_withdraw || r->waiting_broker)
        return;
    cp_broker *b = r->broker;
    if (!r->attached || r->input.fd < 0 || !b->connected || b->fd < 0 || b->route || b->pending ||
        b->expected_generation) {
        retire(r, "lost");
        return;
    }
    struct pollfd p[2] = {r->input, {.fd = b->fd, .events = POLLIN | POLLRDHUP}};
    int pending = poll(p, 2, 0);
    if (pending < 0) {
        retire(r, "unknown");
        return;
    }
    if (pending)
        return;
    r->draining = false;
    lifetime(r, "drained");
}

static void check(gr86_route *r)
{
    if (!r->serial || !r->submitted || !r->candidate || r->matched)
        return;
    /* A pending withdrawal, peer close, or list refresh wins. Check again
     * after the event instead of waiting for a timer or a UI label. */
    struct pollfd p = {.fd = r->input.fd, .events = POLLIN | POLLRDHUP};
    if (poll(&p, 1, 0) || !cp_broker_matches_link(r->broker, r->serial, r->candidate, r->remote))
        return;
    if (r->ordinal == UINT64_MAX) {
        retire(r, "unknown");
        return;
    }
    r->matched = true;
    r->ordinal++;
    r->report("matched");
    lifetime(r, "matched");
}

static void consume(gr86_route *r, const struct gr86_offer *p)
{
    static const uint8_t blank[6] = {0};
    if (!p->number) {
        retire(r, "unknown");
        return;
    }
    if (p->action == GR86_ADD) {
        if (r->serial || p->number <= r->broker->last_connection) {
            retire(r, "ignored");
            return;
        }
        if (r->pre_match_drain) {
            /* No proof of clearance yet. Discard this whole new serial
             * as well, without terminating the long-lived listener. */
            r->broker->last_connection = p->number;
            r->waiting_withdraw = true;
            r->report("quarantined");
            return;
        }
        if (r->draining || !cp_broker_expect_link(r->broker, p->number, p->local, p->remote)) {
            retire(r, "late");
            return;
        }
        r->serial = p->number;
        memcpy(r->remote, p->remote, sizeof r->remote);
        memcpy(r->local_bt, p->local, sizeof r->local_bt);
        r->report("offered");
        return;
    }
    if ((p->action != GR86_WITHDRAW && p->action != GR86_SUBMITTED) || memcmp(p->local, blank, 6) ||
        memcmp(p->remote, blank, 6)) {
        retire(r, "unknown");
        return;
    }
    if (r->pre_match_drain && p->action == GR86_SUBMITTED &&
        p->number == r->broker->last_connection)
        return;
    if (r->waiting_withdraw) {
        if (p->action != GR86_WITHDRAW || p->number != r->broker->last_connection) {
            retire(r, "unknown");
            return;
        }
        r->waiting_withdraw = false;
        r->report("withdrawn");
        check_drain(r);
        return;
    }
    if (r->draining) {
        retire(r, "unknown");
        return;
    }
    if (!r->serial) {
        r->report("ignored");
        return;
    }
    if (p->number != r->serial) {
        retire(r, "unknown");
        return;
    }
    if (p->action == GR86_WITHDRAW) {
        /* An unobserved prior list could arrive after the next add.
         * No serial is carried on the stock list. A new reservation is
         * safe only after a matched add and a stock route clearance. */
        if (r->matched) {
            release(r, "withdrawn");
            r->draining = r->waiting_broker = true;
        } else {
            release(r, "withdrawn");
            /* The stock list lacks a serial. Quarantine all late records
             * until positive evidence of Bluetooth absence and queue drain. */
            r->pre_match_drain = r->draining = r->waiting_broker = true;
            r->report("awaiting_clearance");
        }
        return;
    }
    if (r->submitted) {
        retire(r, "unknown");
        return;
    }
    r->submitted = true;
    r->report("submitted");
    check(r);
}

void gr86_route_read(gr86_route *r, short events)
{
    if (r->input.fd < 0)
        return;
    if (events != POLLIN) {
        retire(r, events & (POLLHUP | POLLRDHUP) ? "lost" : "unknown");
        return;
    }
    if (!r->attached) {
        int fd = accept4(r->input.fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0 || !from_telephone(fd)) {
            if (fd >= 0)
                close(fd);
            retire(r, "unknown");
            return;
        }
        close(r->input.fd);
        r->input.fd = fd;
        r->attached = true;
        r->report("attached");
        return;
    }
    struct gr86_offer packet;
    ssize_t n = recv(r->input.fd, &packet, sizeof packet, MSG_DONTWAIT | MSG_TRUNC);
    if (n != (ssize_t)sizeof packet) {
        retire(r, "unknown");
        return;
    }
    consume(r, &packet);
}

void gr86_route_notice(gr86_route *r, const cp_broker_notice *n, uint32_t candidate)
{
    if (r->draining) {
        if (r->pre_match_drain) {
            if (n->kind == CP_NOTICE_UNKNOWN || n->kind == CP_NOTICE_GONE) {
                retire(r, "lost");
                return;
            }
            if (n->kind != CP_NOTICE_LIST || (!n->empty_list && !n->bluetooth_absent) ||
                n->selected)
                return;
            r->pre_match_drain = false;
        }
        /* A valid list of known non-Bluetooth devices proves the old BT
         * route is absent, even while USB remains. Selection failure alone
         * cannot prove that: ambiguous or BT-bearing lists still retire. */
        if (n->kind == CP_NOTICE_UNKNOWN || n->kind == CP_NOTICE_GONE ||
            (n->kind == CP_NOTICE_LIST && !n->empty_list && !n->bluetooth_absent)) {
            retire(r, "lost");
            return;
        }
        r->waiting_broker = n->selected || !n->drained;
        check_drain(r);
        return;
    }
    if (!r->serial)
        return;
    /* The stock service can deliver removal before proc_tel withdraws.
     * Drop selection immediately, retaining only the broker's serial
     * high-water mark to correlate the outstanding withdrawal. */
    if (r->matched && r->broker->last_connection == r->serial && n->cleared && !n->selected &&
        (n->kind == CP_NOTICE_DETACH || n->empty_list || n->bluetooth_absent)) {
        release(r, NULL);
        r->draining = r->waiting_withdraw = true;
        r->waiting_broker = !n->drained;
        return;
    }
    /* The first add can produce a list followed by DeviceState records.
     * Wait for the normal client to publish its single, drained entry. A
     * second list, even with the same recycled route, requires fresh proof. */
    if (n->kind == CP_NOTICE_GONE || n->kind == CP_NOTICE_UNKNOWN || n->cleared ||
        r->broker->expected_generation == 0 || r->broker->last_connection != r->serial) {
        retire(r, "lost");
        return;
    }
    if (candidate)
        r->candidate = candidate;
    if (n->drained)
        check(r);
}
