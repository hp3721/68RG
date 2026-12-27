/* A numeric comparison and its successful factory pairing result
 * can arrive without a reverse inquiry. Keep the request on the native
 * task. Nothing here approves a pairing or a CarPlay vehicle. */
enum cp_action {
    CP_PAIR = 1,
    CP_AUTH_OK,
    CP_AUTH_FAILED,
    CP_OPEN,
    CP_READY,
    CP_IAP_END,
    CP_ACL_END,
    CP_HOLD,
    CP_POST,
    CP_RESUME,
    CP_CANCEL,
    CP_ABORT,
    CP_BOND_OK,
    CP_TICKET_FREE,
    CP_TASK_DONE,
    CP_BUSY,
    CP_STOP,
    CP_CONNECTED,
    CP_EXPIRED,
    CP_WIRE = 256
};
enum { CP_AV = 4, CP_PB = 5, CP_MAP = 6, CP_COUNT = 4 };
struct cp_job {
    uint8_t *message;
    uint64_t peer;
    unsigned profile;
    bool posted, cancel;
};
static struct cp_job cp_jobs[CP_COUNT];
static unsigned cp_count;
static uint64_t cp_pairing, cp_opening;
static pthread_mutex_t cp_guard = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t cp_wcm;
static void (*stock_put_bd)(void *, const void *);
static unsigned (*stock_acl_end)(uint64_t);
static void (*stock_auth)(uint16_t, uint64_t, uint8_t, const void *);
static void (*stock_iap_result)(uint16_t, uint64_t, uint8_t);
static void (*stock_iap_response)(uint16_t, uint64_t);
static void (*stock_host)(void **);
static void (*stock_shutdown)(void **);
static uint16_t *cp_control, *cp_sender;

static void (*stock_inquiry)(void *), (*stock_cm_put)(uint16_t, void *), (*stock_connect)(void *);
static void (*stock_incoming)(void *), (*stock_cm_deinit)(void **);
static uint8_t (*stock_media_active)(void);
typedef uint8_t (*cp_match_fn)(void *, void *);
static cp_match_fn stock_match_id;
static void *(*stock_list_find)(void *, cp_match_fn, void *);
static uint16_t *cp_iap_queue, *cp_cm_queue;
static uint8_t *cp_iap_state;
static uint8_t (*stock_linked)(uint64_t);

#include "carplay_retry.inc"
static void cp_admission_resolve(void)
{
    stock_put_bd = dlsym(RTLD_NEXT, "wcm_cmn_Put_BDAddr");
    stock_acl_end = dlsym(RTLD_NEXT, "wcm_gap_clear_connect_acl");
    stock_auth = dlsym(RTLD_NEXT, "wcm_gap_not_auth_result_send");
    stock_iap_result = dlsym(RTLD_NEXT, "wcm_iap_SendNotConnect");
    stock_iap_response = dlsym(RTLD_NEXT, "wcm_iap_SendResConnect");
    stock_host = dlsym(RTLD_NEXT, "wcm_comctl_main_hrcv_msg");
    stock_shutdown = dlsym(RTLD_NEXT, "WCM_COMCTL_main_deinit");
    cp_control = dlsym(RTLD_NEXT, "G_WCM_MAIN_qid_bt_comctl");
    cp_sender = dlsym(RTLD_NEXT, "G_WCM_MAIN_qid_bt_hsnd");
    stock_linked = dlsym(RTLD_NEXT, "wcm_gap_is_connect_acl");
    stock_inquiry = dlsym(RTLD_NEXT, "CsrBtCmInquiryReqHandler");
    stock_cm_put = dlsym(RTLD_NEXT, "CsrBtCmPutMessage");
    stock_connect = dlsym(RTLD_NEXT, "wcm_iap_Req_Iap_Connect");
    stock_incoming = dlsym(RTLD_NEXT, "CsrBtCmL2caAutoConnectIndHandler");
    stock_cm_deinit = dlsym(RTLD_NEXT, "CsrBtCmDeinit");
    stock_media_active = dlsym(RTLD_NEXT, "wcm_avp_Util_CheckState_is_link_active_all");
    stock_match_id = dlsym(RTLD_NEXT, "CsrBtCmL2caFindL2caConnElementFromBtConnId");
    stock_list_find = dlsym(RTLD_NEXT, "CsrCmnListSearch");
    cp_iap_queue = dlsym(RTLD_NEXT, "G_WCM_MAIN_qid_btapi_iap");
    cp_iap_state = dlsym(RTLD_NEXT, "g_iap_state");
    cp_cm_queue = dlsym(RTLD_NEXT, "CSR_BT_CM_IFACEQUEUE");
    uintptr_t b = (uintptr_t)stock_put_bd - 0x264c30;
    if (cp_retry_resolve(b) && stock_put_bd && iap_receive_pc &&
        (uintptr_t)stock_linked == b + 0x273860 && (uintptr_t)stock_inquiry == b + 0x345aa0 &&
        (uintptr_t)stock_cm_put == b + 0x3572e0 && (uintptr_t)stock_connect == b + 0x2ab9f0 &&
        (uintptr_t)stock_incoming == b + 0x354720 && (uintptr_t)stock_cm_deinit == b + 0x356da0 &&
        (uintptr_t)stock_media_active == b + 0x2631b0 &&
        (uintptr_t)stock_match_id == b + 0x355d70 && (uintptr_t)stock_list_find == b + 0x3fa620 &&
        (uintptr_t)cp_iap_queue == b + 0x85a4a0 && (uintptr_t)cp_iap_state == b + 0x860080 &&
        (uintptr_t)cp_cm_queue == b + 0x85a430 && (uintptr_t)stock_acl_end == b + 0x2742e0 &&
        (uintptr_t)stock_auth == b + 0x292090 && (uintptr_t)stock_iap_response == b + 0x2aa390 &&
        (uintptr_t)stock_host == b + 0x267bd0 && (uintptr_t)stock_shutdown == b + 0x267a60 &&
        (uintptr_t)cp_control == b + 0x85a470 && (uintptr_t)cp_sender == b + 0x85a3c2 &&
        (uintptr_t)dlsym(RTLD_NEXT, "WCM_COMCTL_main") == b + 0x268270 &&
        (uintptr_t)dlsym(RTLD_NEXT, "wcm_gap_not_ssp_req_num_confirm_send") == b + 0x292870 &&
        (uintptr_t)dlsym(RTLD_NEXT, "wcm_iap_SendNotConnect") == b + 0x2aa670 &&
        (uintptr_t)dlsym(RTLD_NEXT, "wcm_iap_SendNotDisconnect") == b + 0x2aa8d0)
        cp_wcm = b;
}
static uint64_t cp_key(uint64_t a)
{
    a &= UINT64_C(0xffff00ff00ffffff);
    return a == UINT64_C(0xffff00ff00ffffff) ? 0 : a;
}
#include "carplay_enrollment.inc"
#include "carplay_intent.inc"
static bool cp_pending(uint64_t peer)
{
    return peer && (peer == cp_intent || peer == cp_pairing || peer == cp_opening);
}
static void cp_log(unsigned action, unsigned profile)
{
    cp_note(0x26200 + action, profile);
}
/* Called on the factory scheduler. Post in arrival order, never call
 * profile handlers on a different task. An in-flight ticket remains
 * cancellable until COMCTL actually consumes that exact message. */
static void cp_event(uint64_t addr, unsigned action)
{
    uint64_t key = cp_key(addr);
    uint8_t *post[CP_COUNT], *media[3], *kick = NULL;
    unsigned nmedia = 0;
    unsigned count = 0;
    uint64_t replaced = 0;
    if (!key && action != CP_EXPIRED && action != CP_TICKET_FREE && action != CP_TASK_DONE)
        return;
    pthread_mutex_lock(&cp_guard);
    if (action == CP_EXPIRED) {
        if (!cp_enrolling || addr != cp_epoch)
            goto done;
        cp_guard_timer = 0;
        key = cp_enrolling;
        cp_end_enrollment(EN_LIMIT);
        action = CP_READY;
    } else if (action & CP_WIRE) {
        if (!key || key != cp_enrolling)
            goto done;
        if (action & BT_RESTART) {
            cp_evidence = 0;
            cp_note(BT_ENROLL + EN_RESET, 0);
        }
        if (action & BT_REJECTED)
            cp_end_enrollment(EN_REJECT);
        else {
            if ((action & BT_ACCEPTED) && !(cp_evidence & BT_ACCEPTED))
                cp_note(BT_ENROLL + EN_ACCEPT, 0);
            cp_evidence |= action & 255;
            if (!(cp_evidence & BT_ACCEPTED) || !(cp_evidence & (BT_IDENTIFIERS | BT_AVAILABLE)))
                goto done;
            cp_end_enrollment(cp_evidence & BT_IDENTIFIERS ? EN_PEER : EN_AVAILABLE);
        }
        action = CP_READY;
    }
    switch (action) {
        case CP_PAIR:
            if (cp_pairing != key) {
                replaced = cp_pairing ? cp_pairing : cp_enrolling;
                cp_clear_intent(cp_intent);
                cp_pairing = key;
                if (cp_forget(key)) {
                    cp_intent = key;
                    cp_mark(CP_MATCH, 0);
                }
            }
            break;
        case CP_OPEN:
            if (cp_opening && cp_opening != key)
                cp_clear_intent(cp_opening);
            if (!cp_internal)
                cp_decision(CP_NATIVE_OPEN);
            cp_opening = key;
            if (cp_scheduled == key)
                cp_scheduled = 0;
            break;
        case CP_BOND_OK:
        case CP_AUTH_OK:
        case CP_AUTH_FAILED:
            cp_forget(key);
            if (key != cp_pairing) {
                if (action == CP_BOND_OK)
                    cp_decision(CP_UNMATCHED);
                goto done;
            }
            cp_pairing = 0;
            if (action == CP_BOND_OK) {
                cp_bonded = key;
                cp_bond_ms = mono_ms();
                if (!cp_intent) {
                    cp_intent = key;
                    cp_decision(CP_NUMERIC);
                }
                action = CP_AUTH_OK;
            }
            if (action == CP_AUTH_FAILED) {
                if (key == cp_opening)
                    cp_opening = 0;
                cp_clear_intent(key);
            } else if (key == cp_intent && key != cp_opening) {
                cp_waiting = key;
                if (cp_ticket && !cp_scheduled)
                    cp_decision(CP_WAIT_TICKET);
            }
            break;
        case CP_TASK_DONE:
            if (!atomic_load(&cp_wait_signal))
                goto done;
            break;
        case CP_BUSY:
            if (cp_intent != key || cp_opening || cp_ticket)
                goto done;
            cp_waiting = key;
            atomic_store(&cp_wait_signal, true);
            cp_retry_note(RETRY_BUSY);
            goto done;
        case CP_STOP:
            if (key != cp_intent && key != cp_pairing && key != cp_opening)
                goto done;
            cp_retry_note(RETRY_CANCEL);
            if (key == cp_pairing)
                cp_pairing = 0;
            if (key == cp_opening)
                cp_opening = 0;
            cp_clear_intent(key);
            break;
        case CP_TICKET_FREE:
            break;
        case CP_ABORT:
            if (key == cp_opening)
                goto done;
            cp_clear_intent(key);
            break;
        case CP_CONNECTED:
            if (cp_enrolling == key)
                goto done;
            id_boundary();
            if (cp_begin_enrollment(key)) {
                cp_opening = 0;
                cp_waiting = 0;
                cp_bonded = 0;
                cp_log(CP_READY, 0);
                break;
            }
            action = CP_READY;
            /* fall through */
        case CP_READY:
        case CP_IAP_END:
            if (action == CP_IAP_END)
                id_boundary();
            if (key != cp_opening && key != cp_intent)
                goto done;
            cp_clear_intent(key);
            if (key == cp_opening)
                cp_opening = 0;
            break;
        case CP_ACL_END:
            if (key == cp_enrolling || key == cp_opening)
                id_boundary();
            cp_forget(key);
            cp_clear_intent(key);
            if (key == cp_pairing)
                cp_pairing = 0;
            if (key == cp_opening)
                cp_opening = 0;
            break;
        default:
            goto done;
    }
    if (action <= CP_ACL_END)
        cp_log(action, 0);
    kick = cp_reconcile();
    for (unsigned i = 0; i < cp_nmedia; i++) {
        struct cp_media *j = cp_media + i;
        if (j->posted || j->peer == cp_intent)
            continue;
        j->posted = true;
        media[nmedia++] = j->msg;
        cp_mark(CP_RETURNED, j->psm);
    }
    for (unsigned i = 0; i < cp_count; i++) {
        struct cp_job *j = &cp_jobs[i];
        if (j->peer == replaced ||
            (j->peer == key && (action == CP_AUTH_FAILED || action == CP_ACL_END)))
            j->cancel = true;
        if (j->posted ||
            (!j->cancel && (j->profile != 1 || j->peer == cp_intent) && cp_pending(j->peer)))
            continue;
        j->posted = true;
        post[count++] = j->message;
        cp_log(CP_POST, j->profile);
    }
done:
    pthread_mutex_unlock(&cp_guard);
    if (kick)
        CsrSchedMessagePut(*cp_iap_queue, 0x20d, kick);
    for (unsigned i = 0; i < nmedia; i++)
        CsrSchedMessagePut(*cp_cm_queue, 5, media[i]);
    for (unsigned i = 0; i < count; i++)
        CsrSchedMessagePut(*cp_control, 0x20d, post[i]);
}

/* Cancel unstarted work locally. The COMCTL busy flag was never taken,
 * so send the normal 0x0106 completion directly to the host sender.
 * The original 21/23-byte allocation fits the 17-byte basic result. */
static void cp_cancel(uint8_t *m, unsigned profile)
{
    memset(m, 0, 15 + m[2]);
    m[0] = 0x80;
    m[2] = 2;
    m[11] = 0x20;
    m[12] = profile;
    m[14] = 1;
    m[15] = 6;
    m[16] = 1;
    cp_log(CP_CANCEL, profile);
    CsrSchedMessagePut(*cp_sender, 0x20d, m);
}
static void cp_remove(unsigned i)
{
    cp_count--;
    memmove(cp_jobs + i, cp_jobs + i + 1, (cp_count - i) * sizeof *cp_jobs);
    cp_jobs[cp_count] = (struct cp_job){0};
}
static bool cp_defer(uint8_t *state)
{
    uint8_t *m = NULL, *cancel = NULL;
    if (!state)
        return false;
    memcpy(&m, state, sizeof m);
    if (!m || m[0] || m[1] || m[3] || m[11] != 0x10)
        return false;
    unsigned profile = m[12];
    if (profile != 1 && (profile < CP_AV || profile > CP_MAP))
        return false;
    bool connect = m[14] == 1 && m[2] == (profile == CP_MAP ? 8 : 6);
    bool disconnect = m[14] == 2 && m[2] == 7;
    if (!connect && !disconnect)
        return false;
    uint64_t key = cp_key((uint64_t)m[15] << 56 | (uint64_t)m[16] << 48 | (uint64_t)m[17] << 32 |
                          (uint64_t)m[18] << 16 | (uint64_t)m[19] << 8 | m[20]);
    if (!key)
        return false;
    bool held = false;
    pthread_mutex_lock(&cp_guard);
    for (unsigned i = 0; i < cp_count; i++) {
        struct cp_job *j = &cp_jobs[i];
        if (j->profile != profile)
            continue;
        if (j->message == m) {
            if (j->cancel) {
                cancel = m;
                held = true;
            } else if ((profile != 1 || key == cp_intent) && cp_pending(j->peer)) {
                j->posted = false;
                held = true;
            } else
                cp_log(CP_RESUME, profile);
            if (cancel || !held)
                cp_remove(i);
            goto out;
        }
        if (j->peer != key)
            goto out;
        /* A subsequent command for this peer supersedes the old
         * connect. Never let a queued connect overtake a disconnect. */
        if (j->posted) {
            j->cancel = true;
            goto out;
        } else {
            cancel = j->message;
            cp_remove(i);
        }
        break;
    }
    if (connect && (profile != 1 || key == cp_intent) && cp_pending(key) && !state[8 + profile] &&
        cp_count < CP_COUNT && *cp_control != *cp_sender && *cp_control < 0x800 &&
        *cp_sender < 0x800) {
        cp_jobs[cp_count++] = (struct cp_job){m, key, profile, false, false};
        cp_log(CP_HOLD, profile);
        held = true;
    }
out:
    pthread_mutex_unlock(&cp_guard);
    if (held) {
        uint8_t *empty = NULL;
        memcpy(state, &empty, sizeof empty);
    }
    if (cancel)
        cp_cancel(cancel, profile);
    return held;
}

#define ADMISSION_EXPORT __attribute__((visibility("default"), noinline))
#define CP_INIT(fn)                                                                                \
    int saved = errno;                                                                             \
    pthread_once(&g_resolve_once, resolve_symbols);                                                \
    if (!(fn))                                                                                     \
    _exit(126)
ADMISSION_EXPORT void wcm_comctl_main_hrcv_msg(void **ctx)
{
    CP_INIT(stock_host);
    bool held = cp_wcm && (uintptr_t)__builtin_return_address(0) == cp_wcm + 0x2683b8 && ctx &&
                cp_defer(*ctx);
    errno = saved;
    if (!held)
        stock_host(ctx);
}
static void cp_reset_media(void)
{
    while (cp_nmedia) {
        struct cp_media j = cp_media[--cp_nmedia];
        if (!j.posted)
            CsrPmemFree(j.msg);
    }
    memset(cp_media, 0, sizeof cp_media);
    memset(cp_seen, 0, sizeof cp_seen);
    cp_end_enrollment(EN_LOST);
    cp_bonded = 0;
    atomic_store(&cp_wait_signal, false);
    cp_waiting = cp_intent = cp_scheduled =
        0; /* Preserve ownership until WCM consumes any stale ticket. */
}
ADMISSION_EXPORT void WCM_COMCTL_main_deinit(void **ctx)
{
    CP_INIT(stock_shutdown);
    pthread_mutex_lock(&cp_guard);
    while (cp_count) {
        struct cp_job job = cp_jobs[--cp_count];
        if (!job.posted)
            CsrPmemFree(job.message);
    }
    memset(cp_jobs, 0, sizeof cp_jobs);
    cp_pairing = cp_opening = 0;
    cp_reset_media();
    pthread_mutex_unlock(&cp_guard);
    errno = saved;
    stock_shutdown(ctx);
}
ADMISSION_EXPORT void wcm_cmn_Put_BDAddr(void *dest, const void *address)
{
    CP_INIT(stock_put_bd);
    uintptr_t site = (uintptr_t)__builtin_return_address(0) - cp_wcm;
    unsigned action = site == 0x292973 ? CP_PAIR : site == 0x2aaa25 ? CP_IAP_END : 0;
    if (cp_wcm && action && dest && address) {
        uint64_t addr;
        memcpy(&addr, address, sizeof addr);
        cp_event(addr, action);
    }
    errno = saved;
    stock_put_bd(dest, address);
}
ADMISSION_EXPORT unsigned wcm_gap_clear_connect_acl(uint64_t addr)
{
    CP_INIT(stock_acl_end);
    if (cp_wcm)
        cp_event(addr, CP_ACL_END);
    errno = saved;
    return stock_acl_end(addr);
}
ADMISSION_EXPORT void wcm_gap_not_auth_result_send(uint16_t result, uint64_t addr, uint8_t kind,
                                                   const void *opaque)
{
    CP_INIT(stock_auth);
    errno = saved;
    stock_auth(result, addr, kind, opaque);
    saved = errno;
    if (cp_wcm)
        cp_event(addr, result != 1 ? CP_AUTH_FAILED : kind == 1 ? CP_BOND_OK : CP_AUTH_OK);
    errno = saved;
}
ADMISSION_EXPORT void wcm_iap_SendNotConnect(uint16_t result, uint64_t addr, uint8_t connection)
{
    CP_INIT(stock_iap_result);
    errno = saved;
    stock_iap_result(result, addr, connection);
    int after = errno;
    if (cp_wcm)
        cp_event(addr, result == 1 ? CP_CONNECTED : CP_READY);
    errno = after;
}
ADMISSION_EXPORT void wcm_iap_SendResConnect(uint16_t result, uint64_t addr)
{
    CP_INIT(stock_iap_response);
    if (cp_wcm && result == 1)
        cp_event(addr, CP_OPEN);
    errno = saved;
    if (cp_internal && cp_internal == cp_key(addr)) {
        /* No host requester owns this synchronous response. Transport
         * notifications and all host-initiated responses stay native. */
        cp_response = result;
        cp_accepted = result == 1;
        if (cp_accepted)
            cp_mark(CP_ACCEPT, 0);
        else if (result != 0x10a && result != 0x10b && result != 0xa02)
            cp_decision(CP_REFUSED);
        errno = saved;
        return;
    }
    stock_iap_response(result, addr);
}
#include "carplay_incoming.inc"
#include "carplay_task_events.inc"
#undef CP_INIT
#undef ADMISSION_EXPORT
