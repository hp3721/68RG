ADMISSION_EXPORT void CsrBtCmInquiryReqHandler(void *cm)
{
    CP_INIT(stock_inquiry);
    if (cp_wcm && cm && !((uint8_t *)cm)[0x28]) {
        pthread_mutex_lock(&cp_guard);
        memset(cp_seen, 0, sizeof cp_seen);
        pthread_mutex_unlock(&cp_guard);
    }
    errno = saved;
    stock_inquiry(cm);
}
ADMISSION_EXPORT void CsrBtCmPutMessage(uint16_t q, void *m)
{
    CP_INIT(stock_cm_put);
    if (cp_wcm && (uintptr_t)__builtin_return_address(0) == cp_wcm + 0x346104)
        cp_report(m);
    errno = saved;
    stock_cm_put(q, m);
}
ADMISSION_EXPORT void wcm_iap_Req_Iap_Connect(void *ctx)
{
    CP_INIT(stock_connect);
    uint8_t *m = NULL;
    if (cp_wcm && ctx && (uintptr_t)__builtin_return_address(0) == cp_wcm + 0x2ade68)
        memcpy(&m, (uint8_t *)ctx + 0x30, 8);
    pthread_mutex_lock(&cp_guard);
    bool owned = m && m == cp_ticket;
    uint64_t peer = owned ? cp_scheduled : 0;
    if (owned) {
        cp_ticket = NULL;
        cp_scheduled = 0;
    }
    bool start = peer && peer == cp_intent && !cp_opening && cp_idle();
    pthread_mutex_unlock(&cp_guard);
    if (!owned) {
        errno = saved;
        stock_connect(ctx);
        return;
    }
    if (!peer) {
        cp_mark(CP_SUPERSEDED, 0);
        cp_event(0, CP_TICKET_FREE);
        errno = saved;
        return;
    }
    cp_internal = peer;
    cp_accepted = false;
    cp_response = 0;
    errno = saved;
    /* Avoid starting a new ACL or evicting an unrelated link. */
    if (!start && cp_iap_state[0] != 1)
        cp_decision(CP_CHANGED);
    else if (!stock_linked(peer))
        cp_decision(CP_NO_LINK);
    else if (!cp_map_available() || cp_iap_state[0] == 1) {
        cp_internal = 0;
        cp_event(peer, CP_BUSY);
        errno = saved;
        return;
    } else
        stock_connect(ctx);
    saved = errno;
    cp_internal = 0;
    if (!cp_accepted) {
        if (cp_response == 0x10a || cp_response == 0x10b ||
            (cp_response == 0xa02 && cp_iap_state[0] == 1))
            cp_event(peer, CP_BUSY);
        else {
            cp_mark(CP_FALLBACK, 0);
            cp_event(peer, CP_ABORT);
        }
    }
    errno = saved;
}
/* CID has already sent pending. Keep the original CM indication, never
 * issue another L2CA_AutoConnectRsp, never lock the shared manager.
 * Only hold while an authenticated peer has actual iAP work outstanding. */
static bool cp_hold_media(uint8_t *cm)
{
    uint8_t *ind = NULL;
    if (!cm)
        return false;
    memcpy(&ind, cm, 8);
    if (!ind || ind[0] != 0x42 || ind[1] != 5)
        return false;
    uint16_t psm, cid, context, q;
    memcpy(&q, ind + 2, 2);
    memcpy(&psm, ind + 20, 2);
    memcpy(&context, ind + 22, 2);
    memcpy(&cid, ind + 4, 2);
    if (context || !cid || (psm != 0x17 && psm != 0x19 && psm != 0x1b))
        return false;
    uint64_t peer;
    memcpy(&peer, ind + 12, 8);
    peer = cp_key(peer);
    uint32_t id = 0x10000u | cid;
    bool held = false;
    pthread_mutex_lock(&cp_guard);
    for (unsigned i = 0; i < cp_nmedia; i++) {
        if (cp_media[i].msg == ind) {
            cp_nmedia--;
            memmove(cp_media + i, cp_media + i + 1, (cp_nmedia - i) * sizeof *cp_media);
            cp_media[cp_nmedia] = (struct cp_media){0};
            goto done_media;
        }
    }
    if (!peer || peer != cp_intent || peer == cp_pairing ||
        (peer != cp_scheduled && peer != cp_waiting && peer != cp_opening &&
         peer != cp_enrolling) ||
        q != *cp_cm_queue || q >= 0x800 || cm[0x192] || cm[0x1aa] || cp_nmedia >= 3 ||
        stock_media_active() || stock_list_find(cm + 0x640, stock_match_id, &id))
        goto done_media;
    for (unsigned i = 0; i < cp_nmedia; i++)
        if (cp_media[i].psm == psm)
            goto done_media;
    cp_media[cp_nmedia++] = (struct cp_media){ind, peer, psm, false};
    memset(cm, 0, 8);
    held = true;
done_media:
    pthread_mutex_unlock(&cp_guard);
    cp_mark(held ? CP_INBOUND : CP_STOCK, psm);
    return held;
}
ADMISSION_EXPORT void CsrBtCmL2caAutoConnectIndHandler(void *cm)
{
    CP_INIT(stock_incoming);
    bool held = cp_wcm && cp_hold_media(cm);
    errno = saved;
    if (!held)
        stock_incoming(cm);
}
ADMISSION_EXPORT void CsrBtCmDeinit(void **ctx)
{
    CP_INIT(stock_cm_deinit);
    pthread_mutex_lock(&cp_guard);
    cp_reset_media();
    pthread_mutex_unlock(&cp_guard);
    errno = saved;
    stock_cm_deinit(ctx);
}
