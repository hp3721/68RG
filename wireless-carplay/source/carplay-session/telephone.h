#ifndef GR86_TELEPHONE_H
#define GR86_TELEPHONE_H
#include <stdint.h>
#include <stdbool.h>

/* One serialized telephone event loop per broker connection. The callback
 * copies both addresses synchronously. A NULL pair withdraws the offer.
 * A failed callback must disable its channel until both ends are reset. */
typedef bool (*cp_offer_fn)(void *, uint64_t, const uint8_t *, const uint8_t *);
typedef struct {
    uint64_t serial;
    bool live, blocked;
    cp_offer_fn notify;
    void *user;
} cp_telephone;

/* Observe the stock detection call before forwarding it unchanged. A
 * nonzero result is the pending offer number, never proof of pairing.
 * Call cancel on a failed add, timeout or loss, using that exact number.
 * Overlap requires explicit resync at a confirmed idle boundary. */
uint64_t cp_telephone_observe(cp_telephone *t, uint16_t type, unsigned app, unsigned event,
                              const uint8_t *remote, const uint8_t *local);
void cp_telephone_cancel(cp_telephone *t, uint64_t serial);
#endif
