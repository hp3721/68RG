/* Passive A14 broker registration counts for the emulator. See
 * analysis/carplay-broker/device-selection.md and tools/bench/listener.c. */
#include "iap-transport-counts.h"
#include "transport.h"
#include <string.h>

enum {
    SERVICE_LIMIT=0x10400, SERVICE_HEADER=12, COUNT_BYTES=4,
    STRIDE=0x218, ID_OFFSET=0x200, SELECTOR_OFFSET=0x204
};

static uint32_t word(const uint8_t *p)
{
    uint32_t value;
    memcpy(&value,p,sizeof value);
    return value;
}

static void increment(uint64_t *counter)
{
    if (*counter!=UINT64_MAX) ++*counter;
}

static void uncertain(gr86_iap_transport_counts *counts)
{
    increment(&counts->ambiguous);
    counts->active_id=0;
    counts->waiting_clear=true;
}

void gr86_iap_transport_list(gr86_iap_transport_counts *counts,const void *list,size_t bytes)
{
    if (!counts) return;
    if (!list || bytes<COUNT_BYTES || bytes>SERVICE_LIMIT-SERVICE_HEADER ||
        (bytes-COUNT_BYTES)%STRIDE || word(list)!=(bytes-COUNT_BYTES)/STRIDE) {
        uncertain(counts);
        return;
    }
    const uint8_t *rows=(const uint8_t *)list+COUNT_BYTES;
    uint32_t selected=0;
    /* At most 124 records. Check all ID collisions before counting an add,
     * even if the first row contains the only CarPlay transport. */
    for (size_t offset=0;offset<bytes-COUNT_BYTES;offset+=STRIDE) {
        uint32_t id=word(rows+offset+ID_OFFSET);
        uint32_t kind=word(rows+offset+SELECTOR_OFFSET);
        if (!id || (kind!=CP_IAP2_BLUETOOTH && kind!=CP_IAP2_USB_HOST &&
                    kind!=CP_IAP2_USB_DEVICE && kind!=CP_IAP2_OVER_CARPLAY)) {
            uncertain(counts);
            return;
        }
        for (size_t previous=0;previous<offset;previous+=STRIDE) {
            if (word(rows+previous+ID_OFFSET)==id) {
                uncertain(counts);
                return;
            }
        }
        if (kind==CP_IAP2_OVER_CARPLAY) {
            if (selected) {
                uncertain(counts);
                return;
            }
            selected=id;
        }
    }
    if (!selected) {
        /* A clean baseline allows a later add. It is not a detach callback. */
        counts->active_id=0;
        counts->waiting_clear=false;
    } else if (!counts->waiting_clear && !counts->active_id) {
        counts->active_id=selected;
        increment(&counts->adds);
    } else if (counts->active_id && counts->active_id!=selected) {
        /* A replacement without withdrawal cannot prove a fresh edge.
         * Repeating the current registration, even reordered, is a no-op. */
        uncertain(counts);
    }
}

void gr86_iap_transport_detach(gr86_iap_transport_counts *counts,uint32_t local_id)
{
    if (!counts) return;
    if (!local_id) {
        uncertain(counts);
    } else if (counts->active_id==local_id) {
        counts->active_id=0;
        increment(&counts->removals);
    }
}
