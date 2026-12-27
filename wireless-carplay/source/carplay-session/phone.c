/* Pinned TG1CMM A14 client ABI. The initializer copies the callback tables. */
#include "identification.h"
#include <poll.h>
#include "phone.h"
#include <stddef.h>
#include <string.h>

typedef int (*handler)(void *device, const void *parameter, void *context);
typedef struct {
    const uint32_t *status;
    uint16_t count;
} status_update;

typedef struct {
    unsigned char reserved[0x108];
    void *context;
    void *unused;
    const void *identification;
    handler *application;
    handler *stack;
    void *extensions[3];
} device_options;

_Static_assert(sizeof(handler) == 8 && sizeof(status_update) == 16, "A14 x86-64 only");
_Static_assert(offsetof(device_options, context) == 0x108 &&
                   offsetof(device_options, application) == 0x120 &&
                   offsetof(device_options, stack) == 0x128 && sizeof(device_options) == 0x148,
               "unexpected iAP2 layout");
extern void *iAP2ServiceInitDeviceStructure(void *, uint32_t, const device_options *);
extern int iAP2ServiceDeInitDeviceStructure(void *, void *);

cp_status cp_decode_availability(uint32_t value)
{
    switch (value) {
        case 0:
            return CP_STATUS_DISABLED;
        case 1:
            return CP_STATUS_ENABLED;
        default:
            return CP_STATUS_UNKNOWN;
    }
}

static int deliver(cp_phone *p, cp_event event)
{
    const cp_attempt *a = &p->attempt;
    cp_action action = cp_handle(a->session, a->token, a->peer, event);
    if (action != CP_NONE)
        a->enqueue(a->user, a->token, a->peer, action);
    return 0;
}

static int wifi_request(void *device, const void *parameter, void *context)
{
    cp_phone *p = context;
    if (!p || !device || p->device != device || !p->broker->connected || !parameter)
        return -1;
    if (p->subscribed && !p->bt_confirmed) {
        p->request_deferred = true;
        return 0;
    }
    return deliver(p, CP_WIFI_REQUEST);
}

/* A14 field 0 is an array of Bluetooth identifier strings. Field 1 is
 * USB. The parser owns both. Never retain or log the callback data. */
static int transport_identifier(void *device, const void *parameter, void *context)
{
    cp_phone *p = context;
    if (!p || !device || device != p->device || !p->subscribed || !p->broker->connected)
        return -1;
    cp_id_field bt = {0};
    if (parameter)
        memcpy(&bt, parameter, sizeof bt);
    const char *id = NULL;
    if (bt.count == 1 && bt.values)
        memcpy(&id, bt.values, sizeof id);
    size_t n = 0;
    if (id)
        while (n < 18 && id[n])
            n++;
    if (!cp_bt_matches(p->pairing.bluetooth, (const uint8_t *)id, n)) {
        p->request_deferred = p->bt_confirmed = false;
        if (cp_state(p->attempt.session) != CP_ACTIVE)
            return deliver(p, CP_FAILED);
        return 0;
    }
    p->bt_confirmed = true;
    if (!p->request_deferred)
        return 0;
    p->request_deferred = false;
    return deliver(p, CP_WIFI_REQUEST);
}

static int wireless_update(void *device, const void *parameter, void *context)
{
    cp_phone *p = context;
    if (!p || !device || p->device != device || !p->broker->connected)
        return -1;
    cp_status status = CP_STATUS_UNKNOWN;
    if (parameter && p->attempt.decode) {
        status_update update;
        memcpy(&update, parameter, sizeof update);
        if (update.status && update.count == 1) {
            uint32_t value;
            memcpy(&value, update.status, sizeof value);
            status = p->attempt.decode(value);
        }
    }
    if (status == CP_STATUS_ENABLED)
        return deliver(p, CP_PHONE_ENABLED);
    if (status == CP_STATUS_DISABLED)
        return deliver(p, CP_DENIED);
    /* A status we cannot interpret is never permission to release network
     * information. Let an established projection manage its own shutdown. */
    if (cp_state(p->attempt.session) != CP_ACTIVE)
        return deliver(p, CP_FAILED);
    return 0;
}

bool cp_phone_prepare(cp_phone *p, cp_broker *b, uint32_t local_id, const cp_attempt *attempt)
{
    if (!p || p->device || !b || !b->connected || !b->ctx || b->fd < 0 || !attempt ||
        !attempt->session || !attempt->token || !attempt->peer || !attempt->enqueue ||
        !cp_waiting_for(attempt->session, attempt->token, attempt->peer))
        return false;
    handler application[45] = {
        [23] = wireless_update, [24] = transport_identifier, [43] = wifi_request};
    handler stack[6] = {0};
    uint64_t identification[0x140 / 8] = {0};
    device_options options = {
        .context = p, .identification = identification, .application = application, .stack = stack};
    p->local_id = local_id;
    p->route_generation = b->route == local_id && !b->pending ? b->generation : 0;
    p->attempt = *attempt;
    p->broker = b;
    p->device = iAP2ServiceInitDeviceStructure(b->ctx, local_id, &options);
    if (p->device)
        return true;
    *p = (cp_phone)CP_PHONE_INIT;
    return false;
}

bool cp_phone_destroy(cp_phone *p)
{
    if (!p || p->subscribed ||
        (p->receiver_id && cp_active_for(p->attempt.session, p->attempt.token, p->attempt.peer)) ||
        !p->device || !p->broker || !p->broker->ctx)
        return false;
    int rc = iAP2ServiceDeInitDeviceStructure(p->broker->ctx, p->device);
    *p = (cp_phone)CP_PHONE_INIT;
    return rc == 0;
}

/* The factory service library keeps its device lookup table at process
 * scope. Never overlap subscriptions or reuse a detached binding. */
static cp_phone *owner;
extern int iAP2ServiceInitDeviceConnection(void *, void *, const device_options *);
extern int iAP2ServiceHandleEvents(void *);
extern int iAP2ServiceSendMessageToDevice(void *, const uint8_t *, uint32_t, uint32_t);

static bool ready(const cp_phone *p)
{
    if (!p || !p->device || !p->local_id || p->detached || !p->broker || !p->broker->connected ||
        p->broker->fd < 0 || !p->broker->ctx)
        return false;
    int fd;
    memcpy(&fd, p->broker->ctx, sizeof fd);
    return fd == p->broker->fd;
}

static bool subscribe_lists(const cp_accessory *description, void *user)
{
    cp_phone *p = user;
    const device_options options = {.identification = description};
    return iAP2ServiceInitDeviceConnection(p->broker->ctx, p->device, &options) == 0;
}

bool cp_phone_subscribe(cp_phone *p, const cp_pairing *pairing)
{
    if (owner || !ready(p) || p->subscribed || !pairing || !p->route_generation ||
        p->route_generation != p->broker->generation ||
        !cp_broker_matches_link(p->broker, pairing->connection, p->local_id, pairing->bluetooth) ||
        pairing->local_id != p->local_id || pairing->token != p->attempt.token ||
        pairing->peer != p->attempt.peer || !cp_bt_valid(pairing->bluetooth) ||
        !cp_waiting_for(p->attempt.session, p->attempt.token, p->attempt.peer))
        return false;
    /* The owner's device selection must still be current. */
    struct pollfd fd = {p->broker->fd, POLLIN | POLLOUT, 0};
    if (poll(&fd, 1, 0) != 1 || fd.revents != POLLOUT)
        return false;
    const cp_accessory setup_only = {0};
    /* Consume the reservation before entering the service sender. Even a
     * failed submission may have reached the service. */
    cp_broker_cancel_link(p->broker, pairing->connection);
    if (!cp_with_setup_messages(&setup_only, subscribe_lists, p))
        return false;
    p->pairing = *pairing;
    p->subscribed = true;
    owner = p;
    p->broker->route = 0; /* The subscription now owns this route. */
    return true;
}

void cp_phone_disconnected(void *context, uint32_t local_id)
{
    cp_phone *p = owner;
    if (!p || !p->subscribed || context != p->broker->ctx || p->local_id != local_id)
        return;
    /* The stock dispatcher has already removed the entry from its map. */
    owner = NULL;
    p->subscribed = false;
    p->detached = true;
    p->bt_confirmed = p->request_deferred = false;
    p->pairing = (cp_pairing){0};
    if (cp_state(p->attempt.session) != CP_ACTIVE)
        deliver(p, CP_FAILED);
}

bool cp_phone_service_event(cp_phone *p)
{
    if (!ready(p) || p != owner || !p->subscribed)
        return false;
    struct pollfd fd = {p->broker->fd, POLLIN, 0};
    if (poll(&fd, 1, 0) != 1 || fd.revents != POLLIN)
        return false;
    return iAP2ServiceHandleEvents(p->broker->ctx) > 0;
}

/* A detach or loss of availability can be waiting behind the last
 * processed event. Drain the dedicated client before making an external
 * selection or replying. An unread record may also be informational. */
static bool current_subscription(const cp_phone *p)
{
    if (!ready(p) || p != owner || !p->subscribed || !p->bt_confirmed || !p->route_generation ||
        p->route_generation != p->broker->generation || p->broker->pending || p->broker->route)
        return false;
    struct pollfd pending = {p->broker->fd, POLLIN, 0};
    return poll(&pending, 1, 0) == 0;
}

bool cp_phone_service_write(void *user, const cp_phone *p, const uint8_t *data, size_t size)
{
    if (user != p || !current_subscription(p) ||
        !cp_reply_claimed_for(p->attempt.session, p->attempt.token, p->attempt.peer) || !data ||
        size < 6 || size > 128 || data[0] != '@' || data[1] != '@' || data[2] != 0 ||
        data[3] != size || data[4] != 0x57 || data[5] != 3)
        return false;
    /* Don't race a queued revocation or disconnection. Let the owner drain
     * events first. Control messages use link channel zero. */
    struct pollfd fd = {p->broker->fd, POLLIN | POLLOUT, 0};
    if (poll(&fd, 1, 0) != 1 || fd.revents != POLLOUT)
        return false;
    return iAP2ServiceSendMessageToDevice(p->device, data, (uint32_t)size, 0) == 0;
}

bool cp_phone_selected(const cp_phone *p, uint64_t generation, const uint8_t *id, size_t n)
{
    return current_subscription(p) && p->pairing.token == p->attempt.token &&
           p->pairing.peer == p->attempt.peer && p->pairing.local_id == p->local_id && generation &&
           p->ap_generation == generation &&
           cp_connecting_for(p->attempt.session, p->attempt.token, p->attempt.peer) &&
           cp_bt_matches(p->pairing.bluetooth, id, n);
}

bool cp_phone_claim_controller(cp_phone *p, uint64_t generation, const uint8_t *id, size_t n)
{
    if (!cp_phone_selected(p, generation, id, n) || !p->ap_index || p->control_pending ||
        p->control_done)
        return false;
    p->control_pending = true;
    return true;
}

bool cp_phone_control_result(cp_phone *p, uint64_t token, uint64_t peer, uint64_t generation,
                             const uint8_t bluetooth[6], int32_t result)
{
    if (!current_subscription(p) || !p->control_pending || p->control_done || !generation ||
        p->ap_generation != generation || !cp_bt_valid(bluetooth) ||
        p->pairing.local_id != p->local_id || memcmp(p->pairing.bluetooth, bluetooth, 6) ||
        token != p->pairing.token || peer != p->pairing.peer || token != p->attempt.token ||
        peer != p->attempt.peer || !cp_connecting_for(p->attempt.session, token, peer))
        return false;
    p->control_pending = false;
    p->control_done = true;
    if (result)
        deliver(p, CP_FAILED);
    return true;
}

bool cp_phone_controller(cp_phone *p, uint64_t token, uint64_t peer, uint64_t generation,
                         uint32_t ap_index, uint32_t result_index, const uint8_t *txt, size_t size)
{
    bool matches = current_subscription(p) && (!p->ap_index || p->ap_index == ap_index) &&
                   p->pairing.token == token && p->pairing.peer == peer &&
                   p->pairing.local_id == p->local_id && p->ap_generation == generation &&
                   generation && ap_index && ap_index == result_index &&
                   cp_discovering_for(p->attempt.session, token, peer) &&
                   cp_txt_matches(p->pairing.bluetooth, txt, size);
    if (matches)
        p->ap_index = ap_index;
    return matches;
}

bool cp_phone_receiver_started(cp_phone *p, const cp_receiver_start *event)
{
    if (!event || !event->receiver_id || event->transport_type != 2 || !event->ifindex ||
        !current_subscription(p) || !p->control_done || p->control_pending || p->receiver_id ||
        event->ifindex != p->ap_index || !event->generation ||
        event->generation != p->ap_generation || event->token != p->pairing.token ||
        event->peer != p->pairing.peer || p->local_id != p->pairing.local_id ||
        event->token != p->attempt.token || event->peer != p->attempt.peer ||
        !cp_connecting_for(p->attempt.session, event->token, event->peer))
        return false;
    deliver(p, CP_SESSION_STARTED);
    p->receiver_id = event->receiver_id;
    return true;
}

cp_action cp_phone_receiver_disable_bt(cp_phone *p, const cp_pairing *live, uint64_t receiver_id,
                                       const uint8_t *device_id, size_t size)
{
    if (!live || !receiver_id || !current_subscription(p) || p->receiver_id != receiver_id ||
        !live->connection || live->connection != p->pairing.connection ||
        live->local_id != p->local_id || live->local_id != p->pairing.local_id ||
        live->token != p->attempt.token || live->peer != p->attempt.peer ||
        live->token != p->pairing.token || live->peer != p->pairing.peer ||
        memcmp(live->bluetooth, p->pairing.bluetooth, sizeof live->bluetooth) ||
        !cp_bt_matches(live->bluetooth, device_id, size) ||
        !cp_active_for(p->attempt.session, live->token, live->peer))
        return CP_NONE;
    return cp_handle(p->attempt.session, live->token, live->peer, CP_DISABLE_BT);
}

bool cp_phone_receiver_ended(cp_phone *p, uint64_t token, uint64_t peer, uint64_t receiver_id)
{
    /* The Bluetooth route may have been released after projection began. */
    if (!p || !receiver_id || receiver_id != p->receiver_id || token != p->attempt.token ||
        peer != p->attempt.peer || !cp_active_for(p->attempt.session, token, peer))
        return false;
    p->receiver_id = 0;
    deliver(p, CP_ENDED);
    return true;
}

typedef struct {
    cp_phone *phone;
    cp_consume_registration consume;
    void *user;
} link_submission;

static bool submit_link(const cp_registration *link, void *context)
{
    link_submission *request = context;
    request->phone->link_claimed = true;
    return request->consume(link, request->user);
}

bool cp_phone_carplay_link(cp_phone *p, const cp_receiver_start *live,
                           const cp_registration *source, size_t configuration_size,
                           cp_consume_registration consume, void *user)
{
    if (!p || !live || !consume || p->link_claimed || !live->receiver_id ||
        live->receiver_id != p->receiver_id || live->transport_type != 2 ||
        live->ifindex != p->ap_index || live->generation != p->ap_generation ||
        live->token != p->attempt.token || live->peer != p->attempt.peer ||
        !cp_active_for(p->attempt.session, live->token, live->peer))
        return false;
    link_submission request = {p, consume, user};
    return cp_with_carplay_link(source, configuration_size, submit_link, &request);
}
