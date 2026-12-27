#ifndef GR86_LIVE_WIFI_CREDENTIAL_H
#define GR86_LIVE_WIFI_CREDENTIAL_H
#include "live_wifi_observer.h"
#include <stdint.h>

/* On the physical target the AP owner validates the selected local route.
 * Each new request obtains a fresh snapshot. No AP data is persisted here. */
#include "credential_link.h"
#include <poll.h>
#include <stddef.h>

typedef struct {
    int fd;
    enum { CLAIM_IDLE, CLAIM_REQUEST, CLAIM_HEADER, CLAIM_BODY, CLAIM_ACK } phase;
    size_t offset, length;
    uint64_t deadline;
    uint8_t request[CP_CREDENTIAL_REQUEST_BYTES];
    uint8_t response[CP_CREDENTIAL_RESPONSE_MAX];
    uint8_t ack[CP_CREDENTIAL_ACK_BYTES];
} wifi_claim;

static inline bool wifi_paused(const live_wifi_observer *o)
{
    /* A verified Wi-Fi request is an independent provisioning transaction.
     * A valid status zero describes projection availability. A malformed
     * status is never permission to provision. */
    return o->availability == WIFI_INVALID || !o->setup || !o->auth_ok || !o->id_ok;
}

static inline bool start_pending(const live_wifi_observer *o)
{
    return o->session_available && !o->start_sent && o->receiver_ready && o->endpoint_fd >= 0;
}

static inline bool wifi_pending(const live_wifi_observer *o)
{
    return !o->suppressed && !wifi_paused(o) &&
           (o->request_seq != o->submitted_seq || start_pending(o));
}

static inline short wifi_interest(const wifi_claim *c)
{
    return c->phase == CLAIM_REQUEST || c->phase == CLAIM_ACK ? POLLOUT : POLLIN;
}
void wifi_claim_close(wifi_claim *);
bool wifi_claim_begin(wifi_claim *, const live_wifi_observer *, const uint8_t peer[6], uint64_t);
bool wifi_claim_step(wifi_claim *, live_wifi_observer *, const uint8_t peer[6], int control,
                     int lease);
#endif
