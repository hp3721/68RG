/* Dispatch one radio operation at a time. The bridge has no unsolicited
 * readiness event, so STATUS probes are scheduled by the main loop. */
static void close_claim(struct daemon_ctx *d)
{
    if (d->claim.fd >= 0)
        close(d->claim.fd);
    secure_wipe(&d->claim, sizeof d->claim);
    d->claim.fd = -1;
}

static void drop_rpc(struct daemon_ctx *d)
{
    if (d->bridge_fd >= 0)
        close(d->bridge_fd);
    d->bridge_fd = -1;
    d->rpc_pending = false;
}

static bool issue_rpc(struct daemon_ctx *d, const simple_bridge_req *req)
{
    if (d->bridge_fd < 0)
        d->bridge_fd = connect_bridge();
    if (d->bridge_fd < 0 || d->rpc_pending ||
        send(d->bridge_fd, req, sizeof *req, MSG_DONTWAIT | MSG_NOSIGNAL) != (ssize_t)sizeof *req) {
        drop_rpc(d);
        return false;
    }
    d->rpc_pending = true;
    d->rpc_end = mono_ms() + 2000;
    return true;
}

static void retired(struct daemon_ctx *d, const simple_bridge_rep *r)
{
    bool clean = r && r->accepted && r->phase == BRIDGE_PHASE_IDLE && !r->ap_freeze_active &&
                 r->generation == d->generation && !r->vif_added && !r->vif_tainted &&
                 !r->reuse_blocked && !d->net.cleanup_failed;
    blocked |= !clean;
    d->mode = OWNER_MODE_IDLE;
    d->phase = RADIO_IDLE;
    if (blocked || g_stopping || !projection_alive())
        withdraw_offer(d);
    else {
        restore_until = mono_ms() + 5000;
        daemon_log("Radio retired, rechecking before next admission");
    }
    next_probe = 0;
    snprintf(d->detail, sizeof d->detail, "%s",
             clean ? "idle_after_clean_stop" : "stopped_bridge_unretired_or_error");
    daemon_log("Session teardown complete (clean=%d phase=%s vif_added=%u)", (int)clean,
               r ? simple_bridge_phase_name(r->phase) : "unknown", r ? (unsigned)r->vif_added : 0);
}

static void stop_radio(struct daemon_ctx *d)
{
    if (d->net.policy_fd >= 0) {
        close(d->net.policy_fd);
        d->net.policy_fd = -1;
        d->phase = REMOVE_POLICY;
        d->deadline = mono_ms() + 5000;
        return;
    }
    ap_network_stop(&d->net);
    simple_bridge_req req = {
        .magic = SIMPLE_BRIDGE_MAGIC, .version = SIMPLE_BRIDGE_VER, .op = BRIDGE_OP_STOP};
    d->phase = STOP_REPLY;
    d->deadline = mono_ms() + 18000;
    if (!issue_rpc(d, &req))
        retired(d, NULL);
}

static bool teardown_active_session(struct daemon_ctx *d, const char *why)
{
    if (d->mode == OWNER_MODE_STOPPING)
        return true;
    d->ap_dataplane_ready = d->iface_ready = false;
    close_claim(d);
    if (d->adapter) {
        d->adapter->release(d);
        d->adapter = NULL;
    }
    if (d->mode == OWNER_MODE_IDLE)
        return true;
    daemon_log("Tearing down AP session gen=%llu (%s)", (unsigned long long)d->generation, why);
    d->mode = OWNER_MODE_STOPPING;
    d->stable = false;
    if (d->rpc_pending)
        drop_rpc(d);
    secure_wipe(d->passphrase, sizeof d->passphrase);
    memset(d->ssid, 0, sizeof d->ssid);
    secure_wipe(d->dhcp_output, sizeof d->dhcp_output);
    d->live_channel = 0;
    if (d->net.dhcpd_pid > 1) {
        (void)kill(d->net.dhcpd_pid, SIGTERM);
        d->phase = STOP_CHILD;
        d->deadline = mono_ms() + 2500;
    } else
        stop_radio(d);
    return true;
}

/* Use the permanent station adapter, never the generated AP address.
 * Read before the station is disconnected. No identifiers in diagnostics. */
static bool radio_identity(const struct daemon_ctx *d, struct ap_radio_ids *ids)
{
    /* Live head-unit address from TEL's matched local endpoint. The
     * remote peer and any previous boot's radio record are never sources. */
    memcpy(ids->bt, d->carplay_sel.local_bt, 6);
    {
        struct ifreq ifr = {.ifr_name = "eth_wifi"};
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0)
            return false;
        int rc = ioctl(fd, SIOCGIFHWADDR, &ifr);
        close(fd);
        if (rc || ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER)
            return false;
        memcpy(ids->primary, ifr.ifr_hwaddr.sa_data, 6);
    }
    return valid_radio_ids(ids) && memcmp(ids->primary, d->carplay_sel.remote, 6);
}

static bool bring_up_ap_session(struct daemon_ctx *d, const struct ap_adapter *adapter)
{
    if (d->mode != OWNER_MODE_IDLE || blocked || !adapter || d->adapter != adapter ||
        !adapter->still_selected(d))
        return false;
    struct ap_radio_ids ids;
    if (!lease_store(LEASE_CHECK) || !radio_identity(d, &ids)) {
        daemon_log("Lease database or local radio identity unavailable, station unchanged");
        return false;
    }
    struct ap_policy pol;
    load_policy(&pol);
    uint64_t gen = 0;
    if (!random_bytes(&gen, sizeof gen) || !gen || gen == d->generation)
        return false;
    memset(d->ssid, 0, sizeof d->ssid);
    secure_wipe(d->passphrase, sizeof d->passphrase);
    d->ap_dataplane_ready = false;
    struct ap_identity id = {0};
    if (!read_identity(d->identity_fd, &id)) {
        secure_wipe(&id, sizeof id);
        daemon_log("AP identity unavailable, station unchanged");
        blocked = true;
        return false;
    }
    memcpy(d->ssid, id.ssid, sizeof id.ssid);
    memcpy(d->passphrase, id.key, sizeof id.key);
    secure_wipe(&id, sizeof id);
    uint8_t ch = pol.channel, clients = pol.max_clients;

    simple_bridge_req breq = {.magic = SIMPLE_BRIDGE_MAGIC,
                              .version = SIMPLE_BRIDGE_VER,
                              .op = BRIDGE_OP_START,
                              .generation = gen,
                              .channel = ch,
                              .max_clients = clients,
                              .ids = ids,
                              .force_sta_on = 0};
    memcpy(breq.ssid, d->ssid, sizeof d->ssid);
    memcpy(breq.passphrase, d->passphrase, sizeof d->passphrase);

    bool sent = issue_rpc(d, &breq);
    secure_wipe(&breq, sizeof breq);
    d->generation = gen;
    d->mode = adapter->mode;
    d->phase = START_REPLY;
    d->deadline = mono_ms() + 22000;
    snprintf(d->detail, sizeof d->detail, "waiting_for_csr_secondary_vif_ap");
    if (!sent)
        blocked = true;
    return sent;
}

static bool radio_reply(struct daemon_ctx *d, const simple_bridge_rep *r)
{
    if (!r->accepted || r->phase == BRIDGE_PHASE_ERROR)
        return false;
    if (d->mode == OWNER_MODE_STOPPING) {
        if (r->phase == BRIDGE_PHASE_IDLE && !r->ap_freeze_active && !r->vif_added)
            retired(d, r);
        else {
            d->phase = WAIT_STOP;
            d->next_status = mono_ms() + 50;
        }
        return true;
    }
    if (r->phase == BRIDGE_PHASE_IDLE)
        return false;
    if (d->phase == START_REPLY)
        daemon_log("AP startup accepted prior_mode=%u", r->prior_mode);
    if (r->phase != BRIDGE_PHASE_AP_READY) {
        d->phase = WAIT_RADIO;
        d->next_status = mono_ms() + 50;
        return true;
    }
    if (r->generation != d->generation || !r->ap_tag || r->ap_tag > 2 ||
        !valid_local_ap_mac(r->ap_mac) || !r->vif_added || !r->nme_vif_ready)
        return false;
    memset(&d->net, 0, sizeof d->net);
    d->net.policy_fd = d->net.trace.socket = -1;
    d->net.dhcpd_pipe = -1;
    d->net.ap_tag = r->ap_tag;
    memcpy(d->net.ap_mac, r->ap_mac, 6);
    d->live_channel = r->effective_channel;
    d->phase = FIND_VIF;
    d->deadline = mono_ms() + 3000;
    return true;
}

static bool network_step(struct daemon_ctx *d)
{
    struct net_state *net = &d->net;
    if (d->phase == FIND_VIF) {
        int result = scan_ap_netdev_once(net->ap_mac, net->ifname, &net->ifindex);
        if (result != 1)
            return result != -2;
        if (!net->ifindex || excluded_ap_ifname(net->ifname) ||
            !ap_prepare_link(net, d->generation, d->live_channel)) {
            daemon_log("AP name verification failed ifindex=%u", net->ifindex);
            return false;
        }
        net->trace.generation = d->generation;
        if (!ap_policy_begin(net))
            return false;
        d->phase = WAIT_POLICY;
        d->deadline = mono_ms() + 3000;
    }
    if (d->phase == WAIT_POLICY) {
        int ready = ap_policy_ready(net);
        if (!ready)
            return true;
        if (ready < 0) {
            daemon_log("AP network policy failed");
            return false;
        }
        daemon_log("network policy ready gen=%llu ifindex=%u", (unsigned long long)d->generation,
                   net->ifindex);
        if (!d->adapter->prepare_receiver(d) ||
            !set_ap_iface_flags(net->ifname, net->ifindex, net->ap_mac, true))
            return false;
        flush_stale_ipv4_on_iface(net->ifname, net->ifindex);
        d->phase = WAIT_MASTER;
        d->deadline = mono_ms() + 3000;
    }
    if (d->phase == WAIT_MASTER) {
        uint32_t index = 0;
        uint8_t up = 0, master = 0, ch = 0, ip = 0;
        probe_ap_iface(net, &index, &up, &master, &ch, &ip);
        if (index != net->ifindex || !up || !master || !ch) {
            if (!up)
                (void)set_ap_iface_flags(net->ifname, net->ifindex, net->ap_mac, true);
            return true;
        }
        if (d->live_channel && ch != d->live_channel)
            return false;
        d->live_channel = ch;
        /* Interface identity is proven independently of the DHCP lease. */
        net->trace.socket = ap_counter_open(net->ifindex);
        daemon_log("counters gen=%llu enabled=%u", (unsigned long long)d->generation,
                   (unsigned)(net->trace.socket >= 0));
        d->iface_ready = true;
        serve_iface_attestation(d);
        if (!start_ipv4_dhcp(net, d->detail, sizeof d->detail))
            return false;
        d->dhcp_used = 0;
        d->phase = WAIT_DHCP;
        d->deadline = mono_ms() + 10000;
    }
    if (d->phase != WAIT_DHCP || !child_alive(net->dhcpd_pid))
        return false;
    {
        size_t space = sizeof d->dhcp_output - d->dhcp_used - 1;
        if (!space)
            return false;
        char *pos = d->dhcp_output + d->dhcp_used;
        ssize_t n = read(net->dhcpd_pipe, pos, space);
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            return true;
        if (n <= 0)
            return false;
        dhcp_feed(net, pos, (size_t)n);
        d->dhcp_used += (size_t)n;
        d->dhcp_output[d->dhcp_used] = 0;
        char expected[48];
        snprintf(expected, sizeof expected, "Listening on LPF/%s/", net->ifname);
        char *line = strstr(d->dhcp_output, expected);
        if (!line || !strstr(line, "/10.0.0.0/24"))
            return true;
    }
    secure_wipe(d->dhcp_output, sizeof d->dhcp_output);
    dhcp_event(net, "listening");
    d->ap_dataplane_ready = true;
    d->phase = RADIO_READY;
    monitor_ap_netdev(net, true);
    snprintf(d->detail, sizeof d->detail, "ap_active(tag=%u,ch=%u)", net->ap_tag, d->live_channel);
    daemon_log("AP READY mode=%s if=%s(idx=%u,tag=%u) ch=%u", simple_owner_mode_name(d->mode),
               net->ifname, net->ifindex, net->ap_tag, d->live_channel);
    return true;
}

static bool advance_radio(struct daemon_ctx *d)
{
    uint64_t now = mono_ms();
    if (d->phase == RADIO_IDLE || d->phase == RADIO_READY)
        return true;
    if (d->phase == REMOVE_POLICY) {
        int result = ap_policy_retired(&d->net, d->deadline);
        if (!result)
            return true;
        daemon_log("AP policy retired clean=%u", (unsigned)(result > 0));
        if (result < 0)
            d->net.cleanup_failed = true;
        stop_radio(d);
        return true;
    }
    if (d->phase == STOP_CHILD || d->phase == STOP_KILL) {
        pid_t pid = d->net.dhcpd_pid;
        pid_t rc = waitpid(pid, NULL, WNOHANG);
        if (rc == pid || (rc < 0 && errno == ECHILD))
            stop_radio(d);
        else if (now >= d->deadline) {
            if (d->phase == STOP_CHILD) {
                if (child_alive(pid))
                    (void)kill(pid, SIGKILL);
                d->phase = STOP_KILL;
                d->deadline = now + 500;
            } else {
                d->net.cleanup_failed = true;
                stop_radio(d);
            }
        }
        return true;
    }
    if (now >= d->deadline)
        return false;
    if (d->rpc_pending) {
        simple_bridge_rep r = {0};
        ssize_t n = recv(d->bridge_fd, &r, sizeof r, MSG_DONTWAIT | MSG_TRUNC);
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            return now < d->rpc_end;
        if (n != sizeof r || r.magic != SIMPLE_BRIDGE_MAGIC || r.version != SIMPLE_BRIDGE_VER)
            return false;
        d->rpc_pending = false;
        if (!radio_reply(d, &r))
            return false;
    }
    if (d->phase == WAIT_RADIO || d->phase == WAIT_STOP) {
        if (now < d->next_status)
            return true;
        simple_bridge_req req = {
            .magic = SIMPLE_BRIDGE_MAGIC, .version = SIMPLE_BRIDGE_VER, .op = BRIDGE_OP_STATUS};
        return issue_rpc(d, &req);
    }
    if (d->phase == FIND_VIF || d->phase == WAIT_POLICY || d->phase == WAIT_MASTER ||
        d->phase == WAIT_DHCP)
        return network_step(d);
    return true;
}
