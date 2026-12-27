/* The CSR segment owns the notification flag. Each binding is single use.
 * Queue work after vendor dispatch, never call the AP state machine inline. */
static bool lower_queued;
static struct {
    unsigned seen;
    bool failed, stop_confirmed;
} lower; /* g_lock */
#define FACT_BIT(k) (1u << (k))
enum {
    LOWER_READY_MASK = FACT_BIT(LOWER_SUB_REQ) | FACT_BIT(LOWER_SUB_DONE) |
        FACT_BIT(LOWER_BEACON_START_REQ) | FACT_BIT(LOWER_BEACON_START_DONE),
    LOWER_ALL_MASK = (1u << (LOWER_BEACON_STOP_DONE + 1)) - 1
};

static void lower_observed(void *unused)
{
    (void)unused;
    if (lower_queued || g_ap_queue >= 0x800)
        return;
    struct csr_task_cmd *note = CsrPmemAlloc(sizeof *note);
    if (!note)
        return; /* CFM also drains evidence, deadlines still apply. */
    *note = (struct csr_task_cmd){.op = CSR_CMD_LOWER};
    lower_queued = true;
    CsrSchedMessagePut(g_ap_queue, BRIDGE_CMD_FAMILY, note);
}

static void lower_drain_locked(void)
{
    static const char *const names[] = {
        "eapol_sub_req",    "eapol_sub_cfm",    "eapol_release_req", "eapol_release_cfm",
        "beacon_start_req", "beacon_start_cfm", "beacon_stop_req",   "beacon_stop_cfm"};
    struct nme_trace trace;
    while (nme_lower_trace_take(&trace))
        bridge_log("client tag=%u seq=%u obs=%llu.%06llu event=%s value=%u aux=0x%x peer=%u "
                   "phone=%u host=%lld rx=%d gen=%llu",
                   g_ap_tag, trace.seq, (unsigned long long)(trace.obs_us / 1000000ULL),
                   (unsigned long long)(trace.obs_us % 1000000ULL), trace.event, trace.value,
                   trace.aux, (unsigned)trace.peer, (unsigned)trace.phone,
                   trace.has_host_tag ? (long long)trace.host_tag : -1LL,
                   trace.has_rx_result ? (int)trace.rx_result : -1,
                   (unsigned long long)g_generation);
    struct nme_lower_fact f;
    int rc;
    while ((rc = nme_lower_take(&f)) > 0) {
        if (f.lifetime != 1 || f.generation != g_generation ||
            (unsigned)f.kind >= sizeof names / sizeof names[0] || (lower.seen & FACT_BIT(f.kind))) {
            bridge_log("lower stale or duplicate fact");
            lower.failed = true;
            continue;
        }
        lower.seen |= FACT_BIT(f.kind);
        bridge_log("lower tag=%u event=%s status=0x%x handle=%u seen=0x%02x", g_ap_tag,
                   names[f.kind], f.status, f.handle, lower.seen);
        if (f.status)
            lower.failed = true;
    }
    if (rc < 0) {
        const char *why = nme_lower_fault_reason();
        bridge_log("lower fault=%s seen=0x%02x", why ? why : "observer_context", lower.seen);
        lower.failed = true;
    }
}

static void lower_log_flush_locked(const char *stage)
{
    unsigned total = 0, dropped = 0;
    nme_lower_trace_stats(&total, &dropped);
    bridge_log("trace-flush stage=%s gen=%llu tag=%u total=%u dropped=%u", stage,
               (unsigned long long)g_generation, g_ap_tag, total, dropped);
}

static void lower_hold_locked(const char *reason)
{
    lower_log_flush_locked("hold");
    bridge_log("hold reason=%s seen=0x%02x missing=0x%02x failed=%u stop_cfm=%u", reason,
               lower.seen, LOWER_ALL_MASK & ~lower.seen, lower.failed, lower.stop_confirmed);
    g_rearm_blocked = true;
    g_vif_tainted = true;
    set_phase_locked(BRIDGE_PHASE_ERROR, reason);
}

/* Called on the AP task only, after either a confirmation or a deferred wake. */
static void lower_progress_locked(void)
{
    lower_drain_locked();
    if (!g_nme_ap_live)
        return;
    if (g_phase == BRIDGE_PHASE_AP_STARTING) {
        if (channel_proof != g_generation || lower.failed) {
            bool bad_ch = (channel_proof != g_generation);
            lower.failed = true;
            g_rearm_blocked = true;
            begin_abort_to_error_locked(bad_ch ? "missing_bss_channel_proof"
                                               : "lower_start_failed");
        } else if ((lower.seen & LOWER_READY_MASK) != LOWER_READY_MASK) {
            set_detail_locked("waiting_for_beacon_and_eapol seen=0x%02x", lower.seen);
            return;
        } else {
            struct nme_lower_ap_metadata m;
            if (!nme_lower_ap_metadata(1, g_generation, &m) || m.interface_id != g_ap_tag ||
                m.ssid_length != strlen(g_ssid) || memcmp(m.ssid, g_ssid, m.ssid_length)) {
                lower.failed = true;
                g_rearm_blocked = true;
                begin_abort_to_error_locked("lower_metadata_mismatch");
            } else if (g_stop_requested) {
                set_phase_locked(BRIDGE_PHASE_AP_STOPPING, "stop_after_inflight_start");
            } else {
                log_sme_vif_map_on_csr(g_ap_tag);
                struct timespec wall = {0};
                if (!clock_gettime(CLOCK_REALTIME, &wall))
                    bridge_log("ready_epoch=%llu.%03lu gen=%llu tag=%u",
                               (unsigned long long)wall.tv_sec,
                               (unsigned long)wall.tv_nsec / 1000000UL,
                               (unsigned long long)g_generation, (unsigned)g_ap_tag);
                bridge_log("phone_reference=%u reason=%s gen=%llu tag=%u",
                           nme_lower_reference_ready() ? 1u : 0u, nme_lower_reference_status(),
                           (unsigned long long)g_generation, (unsigned)g_ap_tag);
                lower_log_flush_locked("ap_ready");
                set_phase_locked(BRIDGE_PHASE_AP_READY, "beacon_and_eapol_confirmed");
            }
        }
        /* The existing state machine queues a single STOP on its next tick. */
        return;
    }
    if (g_phase != BRIDGE_PHASE_AP_STOPPING || !lower.stop_confirmed)
        return;
    if (lower.failed) {
        lower_hold_locked("lower_confirmation_failed_vif_deleting");
        return;
    }
    if (lower.seen != LOWER_ALL_MASK) {
        set_detail_locked("waiting_for_lower_cleanup missing=0x%02x", LOWER_ALL_MASK & ~lower.seen);
        return;
    }
    if (!nme_lower_retire(1, g_generation, false)) {
        lower_hold_locked("lower_retirement_refused_vif_deleting");
        return;
    }
    lower_log_flush_locked("retired");
    bridge_log("lower retired tag=%u seen=0x%02x", g_ap_tag, lower.seen);
    /* Reuse still requires confirmed deletion and StaOn. */
    g_nme_ap_live = false;
    g_vif_tainted = false;
    set_phase_locked(BRIDGE_PHASE_VIF_DELETING, "nme_ap_stopped_deleting_vif");
}
#undef FACT_BIT
