/* A14 event subscriber. Credential replies are owned by the projection loop. */
#define _GNU_SOURCE
#include "trace.h"
#include "live_wifi_observer.h"
#include "identification.h"
#include "peer.h"
#include "session_start.h"
#include "../ui/phone_id.h"
#include <stddef.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef int (*handler)(void *, const void *, void *);
typedef struct {
    unsigned char reserved[0x108];
    void *context, *unused;
    const void *identification;
    handler *application, *stack;
    void *extensions[3];
} device_options;
_Static_assert(offsetof(device_options, context) == 0x108 &&
                   offsetof(device_options, application) == 0x120 &&
                   sizeof(device_options) == 0x148,
               "A14 selected-device callback ABI");

extern void *iAP2ServiceInitDeviceStructure(void *, uint32_t, const device_options *);
extern int iAP2ServiceInitDeviceConnection(void *, void *, const device_options *);
extern int iAP2ServiceDeInitDeviceStructure(void *, void *);
extern int iAP2ServiceHandleEvents(void *);
extern int iAP2ParseDeviceMessage(void *, const unsigned char *, unsigned);

static bool on_route(live_wifi_observer *o, void *device)
{
    return o && device && device == o->device && o->acknowledged && o->broker &&
           o->broker->connected && o->broker->route == o->local_id && !o->broker->pending;
}

/* Optional, selected-link notifications. Neither can start the AP or send
 * credentials. Only a genuine 5702 can do that. Do not retain parser data. */
static int availability(void *device, const void *parameter, void *context)
{
    live_wifi_observer *o = context;
    if (!on_route(o, device))
        return -1;
    cp_id_field f = {0};
    uint32_t value = UINT32_MAX;
    if (parameter)
        memcpy(&f, parameter, sizeof f);
    if (f.count == 1 && f.values)
        memcpy(&value, f.values, sizeof value);
    if (value != 1)
        o->session_available = false;
    ++o->notices;
    selected_event("projection",
                   value == 1   ? "wireless_available"
                   : value == 0 ? "wireless_unavailable"
                                : "wireless_unknown",
                   0, 0);
    o->availability = value == 1 ? WIFI_AVAILABLE : value == 0 ? WIFI_UNAVAILABLE : WIFI_INVALID;
    return 0;
}

static int transport_id(void *device, const void *parameter, void *context)
{
    live_wifi_observer *o = context;
    if (!on_route(o, device))
        return -1;
    cp_id_field f = {0};
    if (parameter)
        memcpy(&f, parameter, sizeof f);
    ++o->notices;
    if (!f.count) {
        selected_event("projection", "transport_no_bt", 0, 0);
        return 0;
    }
    const char *id = NULL;
    if (f.count == 1 && f.values)
        memcpy(&id, f.values, sizeof id);
    bool match = id && cp_bt_matches(o->broker->remote, (const uint8_t *)id, strnlen(id, 18));
    selected_event("projection", match ? "transport_match" : "transport_mismatch", 0, 0);
    if (!match)
        o->suppressed = true;
    else if (!o->suppressed) {
        /* Only a notification binding this Bluetooth peer can provide
         * the optional USB ID. Copy no parser pointers across events. */
        cp_id_field usb = {0};
        _Static_assert(sizeof(cp_id_field) == 16, "4E0E field ABI");
        memcpy(&usb, (const unsigned char *)parameter + sizeof f, sizeof usb);
        const char *serial = NULL;
        if (usb.count == 1 && usb.values)
            memcpy(&serial, usb.values, sizeof serial);
        char normalized[41] = {0};
        if (serial && gr86_phone_id(normalized, serial, strnlen(serial, 41))) {
            if (o->phone_usb[0] && strcmp(o->phone_usb, normalized)) {
                /* A live subscription cannot switch the phone associated
                 * with the user's decision. Keep the saved record intact. */
                selected_event("projection", "transport_conflict", 0, 0);
                o->suppressed = true;
            } else
                memcpy(o->phone_usb, normalized, sizeof normalized);
        }
    }
    return 0;
}

static int request_wifi(void *device, const void *parameter, void *context)
{
    live_wifi_observer *observer = context;
    (void)parameter;
    if (!observer || device != observer->device || !observer->broker || !observer->acknowledged ||
        !observer->broker->connected || observer->broker->route != observer->local_id ||
        observer->broker->pending)
        return -1;
    if (observer->request_seq == UINT64_MAX) {
        observer->suppressed = true;
        return -1;
    }
    ++observer->request_seq;
    /* Coalesce callbacks during setup. Only a new request after a successful
     * queue result can ask for a second reply on this exact live route. */
    if (observer->requests) {
        observer->repeat_pending = true;
        if (observer->repeats < ~0u)
            observer->repeats++;
        selected_event("5702", "repeat", observer->repeats, observer->delivered);
        return 0;
    }
    if (observer->delivered)
        return -1;
    observer->requests++;
    selected_event("5702", "requested", 1, 0);
    puts("GR86 passive stock 5702 callback observed=1");
    return 0;
}

bool live_wifi_observer_attach(live_wifi_observer *observer, cp_broker *broker, uint32_t local_id)
{
    if (!observer || observer->device || !broker || !broker->connected || !broker->ctx ||
        broker->fd < 0 || !local_id || broker->route != local_id || broker->pending)
        return false;
    handler application[45] = {[23] = availability, [24] = transport_id, [43] = request_wifi},
            stack[6] = {0};
    uint64_t identification[0x140 / 8] = {0};
    device_options options = {.context = observer,
                              .identification = identification,
                              .application = application,
                              .stack = stack};
    observer->endpoint_fd = -1;
    observer->broker = broker;
    observer->local_id = local_id;
    observer->device = iAP2ServiceInitDeviceStructure(broker->ctx, local_id, &options);
    if (!observer->device)
        goto failed;
    /* Mirror the wireless RX list in the player identification. */
    const uint16_t received[] = {0x5702, 0x4e0d, 0x4e0e, 0x4300};
    cp_accessory subscription = {0};
    cp_id_field rx = {received, sizeof received};
    memcpy(subscription.preceding + 0x40, &rx, sizeof rx);
    const device_options subscribe = {.identification = &subscription};
    if (iAP2ServiceInitDeviceConnection(broker->ctx, observer->device, &subscribe))
        goto failed;
    puts("GR86 passive stock 5702 subscription queued=1 outbound_5703=0");
    return true;
failed:
    live_wifi_observer_close(observer);
    return false;
}

bool live_wifi_observer_event(live_wifi_observer *observer)
{
    if (!observer || !observer->acknowledged || !observer->device || !observer->broker ||
        !observer->broker->connected || observer->broker->fd < 0)
        return false;
    uint32_t header[5] = {0};
    ssize_t size =
        recv(observer->broker->fd, header, sizeof header, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT);
    if (size < 20 || size > 0x10400 || header[0] != 3 || header[1] != observer->local_id ||
        header[2] != (uint32_t)size)
        return false;
    /* The A14 application parser has no 4300 callback. Consume just that
     * single selected control packet here. All stock messages use A14. */
    uint8_t packet[1044];
    ssize_t got =
        recv(observer->broker->fd, packet, sizeof packet, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT);
    if (got != size)
        return false;
    if (size >= 26 && read_word(packet + 24) == 0x4300) {
        if (!on_route(observer, observer->device) || size > (ssize_t)sizeof packet || header[3] ||
            header[4] != size - 20 ||
            recv(observer->broker->fd, packet, sizeof packet, MSG_TRUNC | MSG_DONTWAIT) != size)
            return false;
        int offer = wireless_offer(packet + 20, size - 20, observer->broker->remote);
        if (offer < 0) {
            selected_event("4300", "invalid_offer", 0, 0);
            observer->suppressed = true;
        } else if (observer->auth_ok && observer->id_ok) {
            if (!offer)
                observer->start_sent = false;
            observer->session_available = offer == 1;
            selected_event("4300", offer ? "session_available" : "session_unavailable", 0, 0);
        } else
            selected_event("4300", "before_setup", 0, 0);
        return true;
    }
    unsigned before_notices = observer->notices;
    unsigned before_requests = observer->requests;
    unsigned before_repeats = observer->repeats;
    int handled = iAP2ServiceHandleEvents(observer->broker->ctx);
    bool wifi_callback = observer->requests > before_requests || observer->repeats > before_repeats;
    /* The selected 5702 callback is the authoritative dispatch witness.
     * A14 can report a different positive/zero service result for a data
     * event than the outer broker packet length. Still reject parse errors
     * and events that neither consumed the frame nor reached our callback. */
    printf("GR86 passive event frame=%zd handled=%d wifi_callback=%d\n", size, handled,
           wifi_callback);
    bool ok =
        handled >= 0 && (handled == size || wifi_callback || before_notices != observer->notices);
    if (!ok)
        selected_event("projection", "data_dispatch_failed", handled, size);
    return ok;
}

/* DeviceState is a service-wide notification. Dispatch it exactly once,
 * including while awaiting ConnectDeviceResp. Never use a foreign state
 * for authorization, route selection, request handling or revocation. */
bool dispatch_device_state(live_wifi_observer *o)
{
    cp_broker *b = o->broker;
    uint32_t msg[68];
    uint64_t generation = b->generation;
    if (!b->connected || !b->ctx || b->pending || !o->local_id || b->route != o->local_id)
        return false;
    ssize_t n = recv(b->fd, msg, sizeof msg, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT);
    if (n != sizeof msg || msg[0] != 7 || (msg[2] && msg[2] != sizeof msg)) {
        selected_event("projection", "state_invalid", n, n == sizeof msg && msg[0] == 7);
        return false;
    }
    /* The stock publisher copies the route verbatim, including zero.
     * Like the idle broker, forward route zero only as information. */
    bool same = msg[1] != 0 && msg[1] == o->local_id;
    /* A14 iap2_service 414a03..414a32 stores the scalar at +0x10c. */
    uint32_t code = msg[67];
    int handled = iAP2ServiceHandleEvents(b->ctx);
    if (handled != n || !b->connected || b->route != o->local_id || b->generation != generation ||
        b->pending) {
        selected_event("projection", "state_dispatch_failed", handled, same);
        return false;
    }
    if (!same) {
        selected_event("projection", msg[1] ? "other_device_state" : "unbound_device_state",
                       handled, 0);
        return true;
    }
    selected_event("projection", "device_state", code <= 255 ? (long)code : -1, 0);
    if (code == 3)
        o->auth_ok = true;
    if (code == 4)
        o->id_ok = true;
    return true;
}

int live_wifi_subscription_step(live_wifi_observer *observer, uint64_t generation, unsigned count)
{
    cp_broker *b = observer->broker;
    if (count > 16 || observer->acknowledged || !b->connected || b->pending ||
        b->generation != generation || b->route != observer->local_id)
        return -1;
    uint32_t header[4] = {0};
    ssize_t size = recv(b->fd, header, sizeof header, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT);
    bool same = header[1] == observer->local_id;
    selected_event("subscribe", "packet", header[0] <= 255 ? header[0] : -1L, size);
    if (size >= 4 && header[0] == 7)
        return dispatch_device_state(observer) ? 0 : -1;
    if (!same) {
        selected_event("subscribe", "wrong_device", 0, 0);
        return -1;
    }
    selected_event("subscribe", "same_device", 1, 0);
    /* A14 iap2_service 419ce2..419d0f writes words 0,1,3 only.
     * iAP2ServiceHandleEvents at 300f6082c8 reads status at +12.
     * Word 2 in this fixed-size reply is unspecified. Never persist it. */
    if (size != 16 || header[0] != 6 || header[3]) {
        selected_event("subscribe", "unexpected_reply", header[2] != 0, header[3] != 0);
        return -1;
    }
    if (header[2])
        selected_event("subscribe", "unused_word_present", 1, 0);
    int handled = iAP2ServiceHandleEvents(b->ctx);
    selected_event("subscribe", "dispatch_result", handled, size);
    if (handled != size || !b->connected || b->route != observer->local_id ||
        b->generation != generation || b->pending) {
        selected_event("subscribe", "dispatch_failed", handled, size);
        return -1;
    }
    observer->acknowledged = true;
    selected_event("subscribe", "accepted", count, 0);
    return 1;
}

void live_wifi_observer_close(live_wifi_observer *observer)
{
    if (!observer)
        return;
    if (observer->device && observer->broker && observer->broker->ctx &&
        observer->broker->connected)
        (void)iAP2ServiceDeInitDeviceStructure(observer->broker->ctx, observer->device);
    *observer = (live_wifi_observer){0};
}
