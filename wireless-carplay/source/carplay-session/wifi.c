/* TG1CMM A14 x86-64. Stock iAP2 library's synchronous in-memory encoder.
 * No connection to the service socket, USB or Bluetooth is made here. */
#include "wifi.h"
#include <string.h>

typedef struct {
    const void *values;
    uint16_t count;
} field;

typedef struct {
    field channel, passphrase, security, ssid;
} parameters;

_Static_assert(sizeof(parameters) == 64 && offsetof(field, count) == 8 &&
                   offsetof(parameters, ssid) == 48,
               "unsupported iAP2 ABI");

extern int iAP2CalcLengthiAP2AccessoryWiFiConfigurationInformationParameter(const parameters *,
                                                                            uint16_t *);
extern void iAP2FillMsgBufiAP2Header(uint8_t **, uint16_t, uint16_t);
extern int iAP2FillMsgBufiAP2AccessoryWiFiConfigurationInformationParameter(uint8_t *,
                                                                            const parameters *,
                                                                            uint16_t *);

static size_t bounded(const char *s, size_t size)
{
    const char *end = memchr(s, 0, size);
    return end ? (size_t)(end - s) : 0;
}

bool cp_wifi_encode_ap(const cp_wifi_ap *ap, uint8_t *buffer, size_t capacity, size_t *length)
{
    if (!ap || !buffer || !length || capacity < CP_WIFI_FRAME_MAX)
        return false;
    *length = 0;
    const size_t name = bounded(ap->ssid, sizeof ap->ssid);
    const size_t key = bounded(ap->passphrase, sizeof ap->passphrase);
    if (!name || key < 8 || !ap->channel)
        return false;
    for (size_t i = 0; i < key; i++)
        if ((unsigned char)ap->passphrase[i] < 32 || (unsigned char)ap->passphrase[i] > 126)
            return false;

    const char *ssid = ap->ssid, *passphrase = ap->passphrase;
    const uint32_t wpa2 = 2;
    parameters args = {{&ap->channel, 1}, {&passphrase, 1}, {&wpa2, 1}, {&ssid, 1}};
    uint16_t body = 0, cursor = 6;
    /* Four TLV headers, two one-byte fields and two string terminators. */
    if (iAP2CalcLengthiAP2AccessoryWiFiConfigurationInformationParameter(&args, &body) ||
        body != 20 + name + key)
        return false;
    uint8_t *out = buffer;
    uint16_t frame_length = body + 6;
    iAP2FillMsgBufiAP2Header(&out, frame_length, 0x5703);
    bool ok = out == buffer &&
              iAP2FillMsgBufiAP2AccessoryWiFiConfigurationInformationParameter(out, &args,
                                                                               &cursor) == 0 &&
              cursor == frame_length;
    if (ok)
        *length = frame_length;
    return ok;
}

static bool encode(const cp_phone *p, const cp_wifi_ap *ap, cp_wifi_write write, void *user)
{
    uint8_t buffer[CP_WIFI_FRAME_MAX] = {0};
    size_t length = 0;
    bool ok =
        cp_wifi_encode_ap(ap, buffer, sizeof buffer, &length) && write(user, p, buffer, length);
    volatile uint8_t *clear = buffer;
    for (size_t i = 0; i < sizeof buffer; i++)
        clear[i] = 0;
    return ok;
}

static bool matches(const cp_phone *p, uint64_t token, uint64_t peer)
{
    return p && p->device && p->broker && p->attempt.session && token && peer &&
           p->attempt.token == token && p->attempt.peer == peer;
}

cp_action cp_wifi_ready(cp_phone *p, uint64_t token, uint64_t peer, uint64_t generation)
{
    if (!matches(p, token, peer))
        return CP_NONE;
    cp_session *s = p->attempt.session;
    if (!generation || (p->ap_generation && p->ap_generation != generation))
        return cp_handle(s, token, peer, CP_FAILED);
    if (cp_state(s) != CP_WAITING)
        return CP_NONE;
    if (!p->broker->connected)
        return cp_handle(s, token, peer, CP_FAILED);
    p->ap_generation = generation;
    return cp_handle(s, token, peer, CP_AP_READY);
}

cp_action cp_wifi_dispatch(cp_phone *p, uint64_t token, uint64_t peer, const cp_wifi_ap *ap,
                           cp_wifi_write write, void *user)
{
    if (!matches(p, token, peer))
        return CP_NONE;
    cp_session *s = p->attempt.session;
    if (!cp_claim_reply(s, token, peer))
        return CP_NONE;
    if (!p->broker->connected)
        return cp_handle(s, token, peer, CP_FAILED);
    cp_action lost = cp_broker_loss(p->broker, s, token, peer);
    if (lost != CP_NONE)
        return lost;
    bool ok = ap && ap->generation && ap->generation == p->ap_generation && write &&
              encode(p, ap, write, user);
    return cp_handle(s, token, peer, ok ? CP_REPLY_SENT : CP_FAILED);
}
