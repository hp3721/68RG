/* Only a fresh, successful numeric bond may extend the profile hold.
 * Timers are factory scheduler callbacks, not a polling or retry mechanism.
 * The captured iOS setup card timed out 30.005 s after accepting pairing.
 * Bound the extra hold from bond success. Never treat expiry as approval. */
extern uint32_t CsrSchedTimerSet(uint32_t, void (*)(uint16_t, void *), uint16_t, void *);
extern uint8_t CsrSchedTimerCancel(uint32_t, uint16_t *, void **);
static uint64_t cp_intent, cp_bonded, cp_bond_ms, cp_enrolling;
static uint32_t cp_guard_timer, cp_epoch;
static unsigned cp_evidence;
enum {
    EN_START = 1,
    EN_ACCEPT,
    EN_PEER,
    EN_AVAILABLE,
    EN_REJECT,
    EN_LIMIT,
    EN_LOST,
    EN_NO_TIMER,
    EN_RESET
};
static void cp_event(uint64_t, unsigned);
static void cp_end_enrollment(unsigned reason)
{
    if (!cp_enrolling)
        return;
    cp_enrolling = 0;
    cp_evidence = 0;
    if (cp_guard_timer) {
        uint16_t id = 0;
        void *arg = NULL;
        CsrSchedTimerCancel(cp_guard_timer, &id, &arg);
        cp_guard_timer = 0;
    }
    cp_note(BT_ENROLL + reason, 0);
}
static void cp_watchdog(uint16_t id, void *context)
{
    (void)id;
    cp_event((uintptr_t)context, CP_EXPIRED);
}
static bool cp_begin_enrollment(uint64_t key)
{
    if (key != cp_bonded || key != cp_intent || key != cp_opening || cp_pairing)
        return false;
    uint64_t elapsed = mono_ms() - cp_bond_ms;
    if (elapsed >= 30000) {
        cp_note(BT_ENROLL + EN_LIMIT, 0);
        return false;
    }
    if (!++cp_epoch)
        ++cp_epoch;
    cp_guard_timer = CsrSchedTimerSet((uint32_t)(30000 - elapsed) * 1000, cp_watchdog, 0,
                                      (void *)(uintptr_t)cp_epoch);
    if (!cp_guard_timer) {
        cp_note(BT_ENROLL + EN_NO_TIMER, 0);
        return false;
    }
    cp_enrolling = key;
    cp_evidence = 0;
    cp_note(BT_ENROLL + EN_START, 0);
    return true;
}
static void bt_progress(uint64_t addr, unsigned events)
{
    if (cp_wcm && events)
        cp_event(addr, CP_WIRE | events);
}
