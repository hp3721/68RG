/* Hold the AP selection lease for the active factory iAP2 route. */
#define _GNU_SOURCE
#include "trace.h"
#include "../ui/route.h"
#include "peer.h"
#include "iap-projection.h"
#include "live_wifi_credential.h"
#include "credential_link.h"
#include "native_ap_selection.h"
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static void report(const char *state)
{
    selected_event("projection", state, 0, 0);
    struct timespec t;
    if (!clock_gettime(CLOCK_BOOTTIME, &t))
        dprintf(2, "GR86_IAP_PROJECTION t=%ld state=%s\n", (long)t.tv_sec, state);
}

/* Existence only. The player has no control or data channel here. */
int gr86_projection_ready(void)
{
    static const struct sockaddr_un marker = {.sun_family = AF_UNIX,
                                              .sun_path = "\0" CP_PROJECTION_READY_SOCKET};
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    if (bind(fd, (const struct sockaddr *)&marker,
             offsetof(struct sockaddr_un, sun_path) + sizeof(CP_PROJECTION_READY_SOCKET)) ||
        listen(fd, 16)) {
        close(fd);
        return -1;
    }
    return fd;
}

bool gr86_projection_ready_drain(int marker)
{
    if (marker < 0)
        return false;
    for (;;) {
        int peer = accept4(marker, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (peer < 0)
            return errno == EAGAIN || errno == EWOULDBLOCK;
        close(peer);
    }
}

static uint64_t now_ms(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t))
        return 0;
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

static bool service_event(gr86_route *r, live_wifi_observer *o, bool *refreshed)
{
    cp_broker *b = r->broker;
    uint32_t tag = 0;
    ssize_t n = recv(b->fd, &tag, sizeof tag, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT);
    if (n < 4) {
        selected_event("projection", "broker_peek_failed", n, n < 0 ? errno : 0);
        return false;
    }
    selected_event("projection", "broker_packet", tag <= 255 ? (long)tag : -1L, n);
    if (tag == 7)
        return dispatch_device_state(o);
    if (tag == 3) {
        unsigned before = o->requests;
        if (!live_wifi_observer_event(o))
            return false;
        if (!before && o->requests)
            report("requested");
        return true;
    }

    /* Permit one independently reproved refresh
     * of the same live selection before any request. A readable broker
     * cannot pass the idle check until after dispatch. */
    uint64_t prior = b->generation;
    bool proved = prior && !b->pending && b->route == o->local_id &&
                  b->last_connection == r->serial && b->expected_generation == prior &&
                  !memcmp(b->remote, r->remote, sizeof b->remote);
    cp_broker_notice notice;
    uint32_t candidate = 0;
    cp_list_result result = cp_broker_observe(b, &candidate, &notice);
    struct pollfd control = r->input;
    if (result == CP_LIST_BLUETOOTH && candidate == o->local_id && proved && !*refreshed &&
        !o->requests && !o->delivered && !poll(&control, 1, 0) &&
        cp_broker_reprove_refresh(b, r->serial, candidate, r->remote, prior)) {
        *refreshed = true;
        report("refreshed");
    }
    selected_event("projection", "broker_notice", notice.kind, result);
    if (notice.kind == CP_NOTICE_LIST && notice.bluetooth_absent)
        report("non_bt_list");
    gr86_route_notice(r, &notice, candidate);
    return result != CP_LIST_ERROR;
}

bool gr86_projection_run(gr86_route *r, int marker, const sigset_t *mask,
                         const volatile sig_atomic_t *stop)
{
    live_wifi_observer observer = {0};
    int ui = -1, waiting = -1;
    bool usb_sent = false;
    observer.guard_fd = -1;
    bool ok = false, refreshed = false;
    wifi_claim claim = {.fd = -1};
    int lease = -1;
    bool accepted = false, failed = false, reconnect_reported = false;
    if (!r->matched || !r->attached || r->input.fd < 0)
        return false;
    struct pollfd pending[2] = {r->input, {r->broker->fd, POLLIN, 0}};
    int n = poll(pending, 2, 0);
    if (n > 0)
        return true;
    if (n < 0 || !cp_broker_matches_link(r->broker, r->serial, r->candidate, r->remote))
        return false;
    report("subscribe_begin");
    if (!live_wifi_observer_attach(&observer, r->broker, r->candidate))
        return false;
    memcpy(observer.local_bt, r->local_bt, 6);
    uint64_t generation = r->broker->generation;
    uint64_t subscribe_end = now_ms() + 4000;
    unsigned states = 0;
    while (!*stop && r->matched) {
        struct pollfd p[] = {r->input,
                             {r->broker->fd, POLLIN, 0},
                             {marker, POLLIN, 0},
                             {lease, POLLIN, 0},
                             {claim.fd, wifi_interest(&claim), 0},
                             {observer.endpoint_fd, POLLIN, 0},
                             {waiting, POLLIN, 0},
                             {ui, POLLIN, 0}};
        uint64_t deadline = observer.acknowledged ? claim.deadline : subscribe_end;
        struct timespec timeout = {0};
        if (deadline) {
            uint64_t now = now_ms();
            if (!now || now >= deadline) {
                if (!observer.acknowledged) {
                    report("subscription_timeout");
                    goto done;
                }
                report("claim_timeout");
                failed = true;
                goto cancel;
            }
            timeout.tv_sec = (deadline - now) / 1000;
            timeout.tv_nsec = (deadline - now) % 1000 * 1000000;
        }
        n = ppoll(p, sizeof p / sizeof p[0], deadline ? &timeout : NULL, mask);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            goto done;
        if (!n)
            continue;
        if (p[0].revents) {
            gr86_route_read(r, p[0].revents);
            continue;
        }
        if (p[2].revents && (p[2].revents != POLLIN || !gr86_projection_ready_drain(marker)))
            goto done;
        if (p[1].revents) {
            if (p[1].revents != POLLIN)
                goto done;
            if (!observer.acknowledged) {
                int ack = live_wifi_subscription_step(&observer, generation, states++);
                if (ack < 0 || (!ack && states > 16)) {
                    report("subscription_failed");
                    goto done;
                }
                if (!ack)
                    continue;
                report("subscribed");
            } else if (!service_event(r, &observer, &refreshed)) {
                report("broker_event_failed");
                goto done;
            }
            selected_event("projection", "dispatch", claim.phase, observer.availability);
            if (!r->matched)
                break;
        }
        if (failed)
            continue;
        if (observer.suppressed) {
            failed = true;
            report("identity_failed");
            goto cancel;
        }
        if (observer.auth_ok && observer.id_ok && observer.acknowledged && ui < 0 && waiting < 0) {
            waiting = ui_begin();
            if (waiting < 0) {
                report("ui_listener_failed");
                failed = true;
                goto cancel;
            }
            report("ui_waiting");
        }
        if (p[6].revents) {
            if (p[6].revents != POLLIN) {
                failed = true;
                goto cancel;
            }
            ui = ui_accept(waiting, r->remote, r->serial);
            if (ui < 0)
                continue;
            close(waiting);
            waiting = -1;
            observer.guard_fd = ui;
            report("ui_connected");
        }
        if (ui >= 0 && !usb_sent && observer.phone_usb[0]) {
            struct ui_identity id = {.serial = r->serial};
            memcpy(id.usb, observer.phone_usb, sizeof id.usb);
            if (send(ui, &id, sizeof id, MSG_DONTWAIT | MSG_NOSIGNAL) != sizeof id) {
                failed = true;
                goto cancel;
            }
            usb_sent = true;
            report("ui_identity_sent");
        }
        if (p[7].revents) {
            char result = 0;
            if (p[7].revents != POLLIN || recv(ui, &result, 1, MSG_TRUNC | MSG_DONTWAIT) != 1 ||
                (result != UI_PAUSED && result != UI_DISPLAYED && result != UI_ALLOWED)) {
                report(result == UI_DENIED ? "ui_declined" : "ui_unavailable");
                failed = true;
                goto cancel;
            }
            if (result == UI_PAUSED || result == UI_DISPLAYED) {
                report(result == UI_DISPLAYED ? "ui_displayed" : "ui_waiting_choice_or_usb");
                if (observer.setup) {
                    /* USB acquired the foreground. Retire the AP generation,
                     * retain only this authenticated subscription. */
                    observer.setup = false;
                    observer.receiver_ready = false;
                    observer.ap_generation = 0;
                    observer.session_available = observer.start_sent = false;
                    observer.submitted_seq = observer.request_seq;
                    observer.delivered = false;
                    observer.repeat_pending = false;
                    reconnect_reported = false;
                    goto cancel;
                }
            } else {
                observer.setup = true;
                report("ui_approved");
            }
        }
        if (!observer.setup)
            continue;
        if (observer.setup && !observer.requests && !reconnect_reported &&
            observer.availability == WIFI_AVAILABLE) {
            report("reconnect_available");
            reconnect_reported = true;
        }
        if (observer.availability == WIFI_INVALID && claim.phase != CLAIM_ACK) {
            report("invalid_availability");
            failed = true;
            goto cancel;
        }
        if (p[3].revents) {
            if (accepted || p[3].revents != POLLIN || gr86_ap_select_ack(lease) != 1) {
                report("selection_closed");
                failed = true;
                goto cancel;
            }
            accepted = true;
            report("selection_accepted");
        }
        /* Never submit in front of a queued withdrawal or broker event. */
        if (p[5].revents) {
            if (observer.receiver_ready || p[5].revents != POLLIN ||
                recv(observer.endpoint_fd, &observer.receiver, sizeof observer.receiver,
                     MSG_TRUNC | MSG_DONTWAIT) != sizeof observer.receiver ||
                !receiver_valid(&observer.receiver) ||
                !cp_bt_matches(r->local_bt, (const uint8_t *)observer.receiver.device, 17)) {
                report("receiver_unavailable");
                failed = true;
                goto cancel;
            }
            observer.receiver_ready = true;
            selected_event("projection", "receiver_verified", observer.receiver.port, 0);
        }
        if (poll(pending, 2, 0) != 0)
            continue;
        if (observer.session_available && observer.endpoint_fd < 0) {
            observer.endpoint_fd = receiver_open();
            if (observer.endpoint_fd < 0) {
                report("receiver_missing");
                observer.session_available = false;
            }
        }
        if (claim.fd >= 0 && claim.phase != CLAIM_ACK && !wifi_pending(&observer)) {
            report("start_cancelled");
            failed = true;
            goto cancel;
        }
        if (observer.setup && lease < 0) {
            /* A remembered phone may seek its saved network without 5702.
             * A reservation alone never requests a credential snapshot. */
            if (!cp_broker_matches_link(r->broker, r->serial, r->candidate, r->remote))
                continue;
            lease = gr86_ap_select_begin(r->candidate, r->remote, r->serial, r->local_bt);
            if (lease < 0) {
                report("selection_open_failed");
                failed = true;
                goto cancel;
            } else
                report("selection_pending");
            continue;
        }
        if (claim.fd >= 0) {
            if (p[4].revents || claim.offset == claim.length) {
                if (!cp_broker_matches_link(r->broker, r->serial, r->candidate, r->remote))
                    continue;
                if ((p[4].revents & (POLLHUP | POLLERR | POLLNVAL)) ||
                    !wifi_claim_step(&claim, &observer, r->remote, r->input.fd, lease)) {
                    report("claim_failed");
                    failed = true;
                    goto cancel;
                }
                if (claim.fd < 0)
                    report("queued");
            }
            if (claim.fd >= 0)
                continue;
        }
        if (!wifi_pending(&observer))
            continue;
        if (!cp_broker_matches_link(r->broker, r->serial, r->candidate, r->remote))
            continue;
        if (!accepted)
            continue;
        if (wifi_claim_begin(&claim, &observer, r->remote, now_ms()))
            continue;
        if (poll(pending, 2, 0) > 0)
            continue;
        report("claim_open_failed");
        failed = true;
    cancel:
        if (failed) {
            if (ui >= 0)
                close(ui);
            if (waiting >= 0)
                close(waiting);
            observer.guard_fd = ui = waiting = -1;
        }
        if (observer.endpoint_fd >= 0) {
            close(observer.endpoint_fd);
            observer.endpoint_fd = -1;
        }
        if (lease >= 0) {
            /* Explicit cancellation cannot create a receiver handover grace. */
            (void)send(lease, "X", 1, MSG_DONTWAIT | MSG_NOSIGNAL);
            close(lease);
            lease = -1;
            accepted = false;
            report("selection_cancelled");
        }
        wifi_claim_close(&claim);
    }
    if (!r->matched)
        report("withdrawn");
    ok = true;
done:
    if (ui >= 0)
        close(ui);
    if (waiting >= 0)
        close(waiting);
    if (observer.endpoint_fd >= 0)
        close(observer.endpoint_fd);
    if (lease >= 0) {
        if (!ok || *stop)
            (void)send(lease, "X", 1, MSG_DONTWAIT | MSG_NOSIGNAL);
        close(lease);
    }
    wifi_claim_close(&claim);
    live_wifi_observer_close(&observer);
    if (!ok)
        report("failed");
    return ok;
}
