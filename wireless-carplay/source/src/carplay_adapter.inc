/* CarPlay-specific ingress. Owns route selection, identity checks and iAP2
 * handoff. No CSR commands, DHCP setup or station policy in this adapter. */
static const struct ap_adapter carplay;
static void handle_carplay_selection(struct daemon_ctx *d)
{
    int sfd = accept4(d->select_listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (sfd < 0)
        return;
    if (!gr86_peer_identity(sfd, GR86_PEER_CARPLAY_OWNER)) {
        close(sfd);
        return;
    }
    d->carplay_sel_fd = sfd;
    d->adapter = &carplay;
    d->select_end = mono_ms() + 2000;
}

static bool advance_selection(struct daemon_ctx *d)
{
    int sfd = d->carplay_sel_fd;
    if (!d->carplay_sel.local_id) {
        if (mono_ms() >= d->select_end)
            return false;
        ssize_t n = recv(sfd, &d->carplay_sel, sizeof d->carplay_sel, MSG_TRUNC | MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            return true;
        if (n != sizeof d->carplay_sel)
            return false;
    }
    gr86_ap_selection_msg sel = d->carplay_sel;
    static const uint8_t zero_mac[6] = {0};
    if (sel.magic != GR86_AP_SELECTION_MAGIC || sel.version != 2 ||
        !memcmp(sel.local_bt, zero_mac, 6) || !memcmp(sel.local_bt, sel.remote, 6) ||
        sel.command != 1 || !sel.local_id || !sel.link_serial || !memcmp(sel.remote, zero_mac, 6))
        return false;
    char fresh[1024];
    struct pollfd live = {sfd, POLLIN, 0};
    if (poll(&live, 1, 0) != 0 || g_stopping || !admission_open(d))
        return false;
    int result = startup_snapshot(HEALTH_SELECT, fresh);
    if (!result)
        return true;
    if (result < 0 || strcmp(fresh, startup_id) || !projection_alive() || !available(d) ||
        poll(&live, 1, 0) != 0 || g_stopping)
        return false;
    /* A matched, authenticated selection can rejoin without requesting
     * credentials. Begin AP startup immediately and let 5702 queue. */
    if (d->wireless && !bring_up_ap_session(d, &carplay))
        return false;
    const uint8_t ack = 1;
    if (send(sfd, &ack, 1, MSG_NOSIGNAL) != 1)
        return false;
    d->select_end = 0;
    daemon_log("Selected Bluetooth route, awaiting Wi-Fi request or saved network rejoin");
    return true;
}

static bool selected_live(const struct daemon_ctx *d)
{
    struct pollfd p = {.fd = d->carplay_sel_fd, .events = POLLIN};
    return p.fd >= 0 && poll(&p, 1, 0) == 0;
}

static bool prepare_carplay_receiver(struct daemon_ctx *d)
{
    if (!media_open(&d->media, d->generation, d->net.ifindex))
        return false;
    d->media.label.serial = d->carplay_sel.link_serial;
    memcpy(d->media.label.remote, d->carplay_sel.remote, 6);
    return true;
}

static void release_carplay(struct daemon_ctx *d)
{
    cancel_health();
    d->select_end = 0;
    media_close(&d->media);
    if (d->carplay_sel_fd >= 0)
        close(d->carplay_sel_fd);
    d->carplay_sel_fd = -1;
    secure_wipe(&d->carplay_sel, sizeof d->carplay_sel);
    if (d->claim_listener >= 0)
        close(d->claim_listener);
    d->claim_listener = -1;
    d->stable = false;
    if (d->mode == OWNER_MODE_IDLE || blocked)
        withdraw_offer(d);
    else
        startup_id[0] = 0;
}

static const struct ap_adapter carplay = {OWNER_MODE_CARPLAY, selected_live,
                                          prepare_carplay_receiver, release_carplay};

static void forget_pending(struct daemon_ctx *d)
{
    teardown_active_session(d, "selection_ended_before_start");
    daemon_log("Selection ended before AP start");
}

static void serve_carplay_credential_claim(struct daemon_ctx *d)
{
    int claim_listener = d->claim_listener;
    int cfd = accept4(claim_listener, NULL, NULL, SOCK_CLOEXEC);
    if (cfd < 0)
        return;
    if (!gr86_peer_identity(cfd, GR86_PEER_CARPLAY_OWNER)) {
        close(cfd);
        return;
    }

    struct ucred route = {0}, client = {0};
    socklen_t len = sizeof route;
    if (getsockopt(d->carplay_sel_fd, SOL_SOCKET, SO_PEERCRED, &route, &len) ||
        len != sizeof route || getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &client, &len) ||
        len != sizeof client || client.pid != route.pid) {
        close(cfd);
        return;
    }
    d->claim = (struct claim_io){.fd = cfd,
                                 .phase = READ_REQUEST,
                                 .length = CP_CREDENTIAL_REQUEST_BYTES,
                                 .deadline = mono_ms() + 4000,
                                 .repeat = d->media.acknowledged};
}

static bool validate_claim(struct daemon_ctx *d)
{
    const uint8_t *req = d->claim.req;
    uint32_t id = 0;
    memcpy(&id, req + 8, 4);
    return !memcmp(req, CP_CREDENTIAL_MAGIC, 4) && req[4] == 1 &&
           req[5] == (d->claim.repeat ? 4 : 1) && !req[6] && !req[7] &&
           id == d->carplay_sel.local_id && !memcmp(req + 12, d->carplay_sel.remote, 6);
}

static bool claim_step(struct daemon_ctx *d)
{
    struct claim_io *c = &d->claim;
    if (c->fd < 0)
        return true;
    if (!selected_live(d) || g_stopping || mono_ms() >= c->deadline)
        return false;
    if (c->phase == CHECK_HEALTH) {
        char fresh[1024], extra;
        ssize_t n = recv(c->fd, &extra, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n >= 0 || (errno != EAGAIN && errno != EINTR))
            return false;
        int health_result = startup_snapshot(HEALTH_CLAIM, fresh);
        if (!health_result)
            return true;
        if (health_result < 0 || strcmp(fresh, startup_id) || !projection_alive() ||
            !selected_live(d) || g_stopping || blocked)
            return false;
        if (d->wireless) {
            if (d->mode != OWNER_MODE_CARPLAY || !d->generation)
                return false;
            c->phase = WAIT_NETWORK;
            daemon_log("Selected Wi-Fi request on reserved AP");
            return true;
        }
        if (!admission_open(d) || !available(d))
            return false;
        daemon_log("Selected Wi-Fi request accepted");
        c->phase = WAIT_NETWORK;
        return bring_up_ap_session(d, &carplay);
    }
    if (c->phase == WAIT_NETWORK) {
        char extra;
        ssize_t n = recv(c->fd, &extra, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n >= 0 || (errno != EAGAIN && errno != EINTR))
            return false;
        if (!d->ap_dataplane_ready)
            return true;
        if (!d->generation || !d->media.setup_phase || !child_alive(d->net.dhcpd_pid))
            return false;
        size_t slen = strlen(d->ssid), plen = strlen(d->passphrase);
        uint8_t *resp = c->resp;
        memcpy(resp, c->req, 18);
        resp[5] = 2;
        resp[7] = d->live_channel;
        memcpy(resp + 18, &d->generation, 8);
        memcpy(resp + 26, c->req + 18, 16);
        resp[42] = (uint8_t)slen;
        resp[43] = (uint8_t)plen;
        memcpy(resp + CP_CREDENTIAL_RESPONSE_BYTES, d->ssid, slen);
        memcpy(resp + CP_CREDENTIAL_RESPONSE_BYTES + slen, d->passphrase, plen);
        c->length = CP_CREDENTIAL_RESPONSE_BYTES + slen + plen;
        c->used = 0;
        c->phase = WRITE_SNAPSHOT;
        c->deadline = mono_ms() + 4000;
    }
    bool writing = c->phase == WRITE_SNAPSHOT;
    uint8_t *buf = writing ? c->resp : c->phase == READ_REQUEST ? c->req : c->ack;
    size_t left = c->length - c->used;
    ssize_t n = writing ? send(c->fd, buf + c->used, left, MSG_NOSIGNAL | MSG_DONTWAIT)
                        : recv(c->fd, buf + c->used, left, MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return true;
    if (n <= 0)
        return false;
    c->used += (size_t)n;
    if (c->used < c->length)
        return true;
    c->used = 0;
    if (c->phase == READ_REQUEST) {
        if (!validate_claim(d)) {
            close_claim(d);
            return true;
        }
        c->phase = WAIT_NETWORK;
        c->deadline = mono_ms() + 44000;
        if (!c->repeat)
            c->phase = CHECK_HEALTH;
        else
            daemon_log("Fresh repeat request on current AP");
        return true;
    }
    if (writing) {
        secure_wipe(c->resp, sizeof c->resp);
        c->phase = READ_ACK;
        c->length = sizeof c->ack;
        return true;
    }
    if (memcmp(c->ack, CP_CREDENTIAL_MAGIC, 4) || c->ack[4] != 1 || c->ack[5] != 3 || c->ack[6] ||
        memcmp(c->ack + 7, c->req + 8, 4) || memcmp(c->ack + 11, c->req + 18, 16))
        return false;
    d->media.acknowledged = true;
    daemon_log("Selected owner acknowledged local Wi-Fi handoff (ch=%u)",
               (unsigned)d->live_channel);
    close_claim(d);
    return true;
}
