/* A14 only. The phone's service UUID differs from the accessory UUID.
 * Keep just positive sightings from this inquiry, never the EIR itself. */
enum {
    CP_SEEN = 1,
    CP_MISS,
    CP_MATCH,
    CP_KICK,
    CP_ACCEPT,
    CP_FALLBACK,
    CP_SUPERSEDED,
    CP_INBOUND,
    CP_RETURNED,
    CP_STOCK
};
static void cp_mark(unsigned code, unsigned value)
{
    cp_note(0x26300 + code, value);
}
enum {
    CP_NUMERIC = 1,
    CP_SLOT_BUSY,
    CP_OUTSTANDING,
    CP_NO_STORAGE,
    CP_NO_LINK,
    CP_REFUSED,
    CP_CHANGED,
    CP_NATIVE_OPEN,
    CP_UNMATCHED,
    CP_WAIT_TICKET
};
static void cp_decision(unsigned code)
{
    cp_note(0x26400 + code, 0);
}
static uint64_t cp_seen[16], cp_scheduled, cp_waiting;
static uint8_t *cp_ticket;
static _Thread_local uint64_t cp_internal;
static _Thread_local bool cp_accepted;
struct cp_media {
    uint8_t *msg;
    uint64_t peer;
    unsigned psm;
    bool posted;
};
static struct cp_media cp_media[3];
static unsigned cp_nmedia;
static bool cp_phone(const uint8_t *p, unsigned size)
{
    static const uint8_t uuid[16] = {0x1a, 0x29, 0xea, 0xab, 0x01, 0x73, 0xbc, 0x88,
                                     0x1c, 0x45, 0x4d, 0xe1, 0x66, 0x24, 0x8d, 0x2d};
    bool seen = false;
    if (!p || size > 240)
        return false;
    while (size) {
        unsigned len = *p++;
        size--;
        if (!len) {
            while (size--)
                if (*p++)
                    return false;
            break;
        }
        if (len > size)
            return false;
        if (*p == 6 || *p == 7) {
            if ((len - 1) % 16)
                return false;
            for (unsigned i = 1; i < len; i += 16)
                if (!memcmp(p + i, uuid, 16))
                    seen = true;
        }
        size -= len;
        p += len;
    }
    return seen;
}
static bool cp_forget(uint64_t key)
{
    for (unsigned i = 0; i < 16; i++)
        if (cp_seen[i] == key) {
            cp_seen[i] = 0;
            return true;
        }
    return false;
}
static void cp_report(uint8_t *m)
{
    if (!m || m[0] || m[1] != 0x84)
        return;
    uint64_t addr;
    uint8_t *p;
    memcpy(&addr, m + 4, 8);
    memcpy(&p, m + 24, 8);
    uint64_t key = cp_key(addr);
    if (!key)
        return;
    bool phone = cp_phone(p, m[17]);
    pthread_mutex_lock(&cp_guard);
    cp_forget(key);
    cp_mark(phone ? CP_SEEN : CP_MISS, 0);
    if (phone && key == cp_pairing && !cp_intent) {
        cp_intent = key;
        cp_mark(CP_MATCH, 0);
    } else if (phone && key != cp_intent) {
        for (unsigned i = 0; i < 16; i++)
            if (!cp_seen[i]) {
                cp_seen[i] = key;
                break;
            }
    }
    pthread_mutex_unlock(&cp_guard);
}
/* This is a local request to the factory task. Never acquire a host
 * COMCTL slot. The factory owns its gates, SPP open, timers and result. */
static bool cp_idle(void)
{
    return cp_iap_state && cp_iap_state[0] > 1 && cp_iap_state[4] <= 1 && cp_iap_queue &&
           *cp_iap_queue && *cp_iap_queue < 0x800 && *cp_iap_queue != *cp_control &&
           *cp_iap_queue != *cp_sender;
}
static uint8_t *cp_schedule(uint64_t key)
{
    if (cp_ticket || cp_opening) {
        cp_decision(CP_OUTSTANDING);
        return NULL;
    }
    if (!cp_idle()) {
        cp_decision(CP_SLOT_BUSY);
        return NULL;
    }
    uint8_t *m = CsrPmemAlloc(22);
    if (!m) {
        cp_decision(CP_NO_STORAGE);
        return NULL;
    }
    memset(m, 0, 22);
    m[2] = 7;
    m[11] = 16;
    m[12] = 8;
    m[14] = 1;
    m[15] = key >> 56;
    m[16] = key >> 48;
    m[17] = key >> 32;
    m[18] = key >> 16;
    m[19] = key >> 8;
    m[20] = key;
    m[21] = 1;
    cp_scheduled = key;
    cp_ticket = m;
    cp_mark(CP_KICK, 0);
    return m;
}
static void cp_clear_intent(uint64_t key)
{
    if (key && cp_enrolling == key)
        cp_end_enrollment(EN_LOST);
    if (cp_bonded == key)
        cp_bonded = 0;
    if (cp_intent == key) {
        cp_intent = 0;
        atomic_store(&cp_wait_signal, false);
    }
    if (cp_waiting == key)
        cp_waiting = 0;
    if (cp_scheduled == key)
        cp_scheduled = 0; /* task still owns the ticket */
}

/* The scheduler owns a posted ticket until the native task consumes it.
 * If a cancelled ticket is still in the queue, its consumption is the
 * wake-up event. Never reuse that message for a different pairing. */
static uint8_t *cp_reconcile(void)
{
    uint64_t key = cp_waiting;
    if (!key || key != cp_intent || key == cp_pairing)
        return NULL;
    if (key == cp_opening) {
        if (atomic_exchange(&cp_wait_signal, false))
            cp_retry_note(RETRY_TAKEN);
        cp_waiting = 0;
        return NULL;
    }
    if (cp_ticket && !cp_scheduled)
        return NULL;
    if (!cp_opening && cp_iap_state && cp_iap_state[0] == 1 && cp_gap[0]) {
        if (!atomic_exchange(&cp_wait_signal, true))
            cp_retry_note(RETRY_INITIALIZING);
        return NULL;
    }
    if (atomic_load(&cp_wait_signal)) {
        if (!cp_gap[0] || cp_opening || !cp_idle() || !stock_linked(key)) {
            cp_retry_note(RETRY_LINK_GONE);
            cp_clear_intent(key);
            return NULL;
        }
        if (cp_factory_busy())
            return NULL;
        atomic_store(&cp_wait_signal, false);
        cp_retry_note(RETRY_RESUME);
    }
    cp_waiting = 0;
    uint8_t *kick = cp_schedule(key);
    if (!kick) {
        cp_clear_intent(key);
        cp_mark(CP_FALLBACK, 0);
    }
    return kick;
}
