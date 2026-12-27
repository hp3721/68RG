#include "telephone.h"
#include "peer.h"
#include <string.h>

void cp_telephone_cancel(cp_telephone *t, uint64_t serial)
{
    if (!t || !t->live || serial != t->serial)
        return;
    t->live = false;
    if (!t->notify || !t->notify(t->user, serial, NULL, NULL))
        t->blocked = true;
}

uint64_t cp_telephone_observe(cp_telephone *t, uint16_t type, unsigned app, unsigned event,
                              const uint8_t *remote, const uint8_t *local)
{
    if (!t || !t->notify || t->blocked || type != 1)
        return 0;
    /* Another Bluetooth detection can displace the pending service list.
     * Withdraw before forwarding even if its supplied addresses are bad. */
    if (t->live) {
        cp_telephone_cancel(t, t->serial);
        if (event)
            t->blocked = true;
        return 0;
    }
    if (!event)
        return 0;
    if (event != 1 || !app || !cp_bt_valid(remote) || !cp_bt_valid(local) ||
        !memcmp(remote, local, 6) || t->serial == UINT64_MAX) {
        t->blocked = true;
        return 0;
    }
    t->serial++;
    if (!t->notify(t->user, t->serial, local, remote)) {
        t->blocked = true;
        return 0;
    }
    t->live = true;
    return t->serial;
}
