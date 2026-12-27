#define _GNU_SOURCE
#include "../receiver/endpoint.h"
#include "identification.h"
#include <string.h>

_Static_assert(sizeof(cp_id_field) == 16 && offsetof(cp_id_field, count) == 8 &&
                   sizeof(cp_wireless_component) == 64 && sizeof(cp_accessory) == 0x140 &&
                   offsetof(cp_accessory, wireless) == 0x118,
               "unexpected A14 layout");

extern int iAP2CalcLengthiAP2WirelessCarPlayTransportComponent(const cp_wireless_component *,
                                                               uint16_t *);

bool cp_with_wireless_transport(const cp_accessory *stock, uint16_t identifier, const char *name,
                                cp_inspect_accessory consume, void *user)
{
    if (!stock || !identifier || !name || !consume || stock->wireless.values ||
        stock->wireless.count)
        return false;
    size_t n = strlen(name);
    if (!n || n > 255)
        return false;
    const uint8_t present = 1;
    cp_wireless_component item = {{&identifier, 1}, {&name, 1}, {&present, 1}, {&present, 1}};
    uint16_t size = 0;
    /* Identifier and name, two presence flags, four TLV headers. */
    if (iAP2CalcLengthiAP2WirelessCarPlayTransportComponent(&item, &size) || size != n + 19)
        return false;
    cp_accessory view;
    memcpy(&view, stock, sizeof view);
    view.wireless.values = &item;
    view.wireless.count = 1;
    return consume(&view, user);
}

_Static_assert(offsetof(cp_registration, accessory) == 0x118 && sizeof(cp_registration) == 0x120,
               "unexpected A14 registration");

typedef struct {
    cp_registration view;
    cp_consume_registration consume;
    void *user;
} registration_context;

static bool forward_registration(const cp_accessory *view, void *user)
{
    registration_context *c = user;
    c->view.accessory = view;
    return c->consume(&c->view, c->user);
}

static bool bluetooth_view(const cp_registration *stock, bool service, uint16_t identifier,
                           const char *name, cp_consume_registration consume, void *user)
{
    if (!stock || !stock->configuration || !stock->accessory || !consume)
        return false;
    uint32_t transport;
    memcpy(&transport, (const uint8_t *)stock->configuration + 8, sizeof transport);
    if (transport != CP_IAP2_BLUETOOTH)
        return false;
    const uint8_t *prefix = stock->accessory->preceding;
    cp_id_field legacy, bt, id;
    memcpy(&legacy, prefix + 0x90, sizeof legacy);
    memcpy(&bt, prefix + 0x108, sizeof bt);
    /* The live player supplies BOTH layouts. Only the service IPC sender
     * reads the modern field unconditionally. A direct generator may prefer
     * legacy, so preserve its original refusal. Never erase either field. */
    if (bt.count != 1 || !bt.values)
        return false;
    if ((legacy.values || legacy.count) && !(service && legacy.values && legacy.count == 1))
        return false;
    memcpy(&id, (const uint8_t *)bt.values + 0x10, sizeof id);
    if (id.count != 1 || !id.values)
        return false;
    uint16_t existing;
    memcpy(&existing, id.values, sizeof existing);
    if (existing == identifier)
        return false;
    registration_context c = {.view = *stock, .consume = consume, .user = user};
    return cp_with_wireless_transport(stock->accessory, identifier, name, forward_registration, &c);
}

bool cp_with_bluetooth_registration(const cp_registration *stock, uint16_t identifier,
                                    const char *name, cp_consume_registration consume, void *user)
{
    return bluetooth_view(stock, false, identifier, name, consume, user);
}

/* These two lengths count bytes, not entries. IDs enter the A14 generator
 * as native uint16_t values. It performs the network-order conversion.
 * Bound temporary storage and preserve adjacent fields (including current). */
enum { MAX_MESSAGE_IDS = 256 };
static bool extend_messages(uint8_t *slot, uint16_t *scratch, const uint16_t *extra, size_t n)
{
    const void *source;
    uint16_t bytes;
    memcpy(&source, slot, sizeof source);
    memcpy(&bytes, slot + 8, sizeof bytes);
    if ((bytes & 1) || (bytes && !source) || bytes > MAX_MESSAGE_IDS * 2)
        return false;
    size_t count = bytes / 2;
    if (bytes)
        memcpy(scratch, source, bytes);
    for (size_t i = 0; i < n; i++) {
        size_t j = 0;
        while (j < count && scratch[j] != extra[i])
            j++;
        if (j != count)
            continue;
        if (count == MAX_MESSAGE_IDS)
            return false;
        scratch[count++] = extra[i];
    }
    bytes = (uint16_t)(count * 2);
    memcpy(slot, &scratch, sizeof scratch);
    memcpy(slot + 8, &bytes, sizeof bytes);
    return true;
}

bool cp_with_setup_messages(const cp_accessory *stock, cp_inspect_accessory consume, void *user)
{
    if (!stock || !consume)
        return false;
    const uint16_t sent[] = {0x5703, 0x4301}, received[] = {0x5702, 0x4e0d, 0x4e0e, 0x4300};
    /* A registration is synchronous. Only offer the additional pair when
     * the factory receiver has a usable advertisement and listening port. */
    int fd = receiver_open();
    unsigned modern = fd >= 0;
    if (fd >= 0)
        close(fd);
    uint16_t tx[MAX_MESSAGE_IDS], rx[MAX_MESSAGE_IDS];
    cp_accessory view;
    memcpy(&view, stock, sizeof view);
    if (!extend_messages(view.preceding + 0x30, tx, sent, 1 + modern) ||
        !extend_messages(view.preceding + 0x40, rx, received, 3 + modern))
        return false;
    return consume(&view, user);
}

static bool add_setup_lists(const cp_registration *view, void *user)
{
    registration_context *c = user;
    c->view = *view;
    return cp_with_setup_messages(view->accessory, forward_registration, c);
}

bool cp_with_wireless_setup(const cp_registration *stock, uint16_t identifier, const char *name,
                            cp_consume_registration consume, void *user)
{
    if (!consume)
        return false;
    registration_context c = {.consume = consume, .user = user};
    return bluetooth_view(stock, true, identifier, name, add_setup_lists, &c);
}

bool cp_with_carplay_link(const cp_registration *source, size_t configuration_size,
                          cp_consume_registration consume, void *user)
{
    uint64_t config[18];
    if (!source || !source->configuration || !source->accessory || !consume ||
        configuration_size != sizeof config)
        return false;
    memcpy(config, source->configuration, sizeof config);
    uint32_t selector;
    memcpy(&selector, &config[1], sizeof selector);
    if (selector != CP_IAP2_BLUETOOTH)
        return false;
    selector = CP_IAP2_OVER_CARPLAY;
    memcpy(&config[1], &selector, sizeof selector);
    cp_registration link = *source;
    link.configuration = config;
    return consume(&link, user);
}
