/* ---------------- Dynamic Secondary AP Netdev & DHCPD ------------------- */

#include "ap_evidence.inc"

struct net_state {
    struct ap_counters trace;
    bool policy_applied;
    pid_t policy_pid;
    int policy_fd;
    char ifname[IFNAMSIZ];
    uint16_t ap_tag;
    uint8_t ap_mac[6];
    uint32_t ifindex;
    bool owns_addr, cleanup_failed;
    pid_t dhcpd_pid;
    int dhcpd_pipe;
    char dhcp_token[16];
    size_t dhcp_token_len;
    unsigned dhcp_events, ack_events;
    bool mdns_joined;
    bool dhcp_skip;
    uint64_t last_net_probe_ms;
    unsigned netdev_events;
    uint32_t obs_ifindex;
    uint8_t obs_up, obs_master, obs_ch, obs_ip, obs_dhcp;
    bool obs_primed;
    char runtime_dir[64];
};

static bool valid_local_ap_mac(const uint8_t mac[6])
{
    static const uint8_t zero[6] = {0};
    static const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    if (!memcmp(mac, zero, 6) || !memcmp(mac, bcast, 6))
        return false;
    return (mac[0] & 0x03u) == 0x02u;
}

static bool excluded_ap_ifname(const char *name)
{
    if (!name || !name[0])
        return true;
    size_t len = strnlen(name, IFNAMSIZ);
    if (!len || len >= IFNAMSIZ)
        return true;
    for (size_t i = 0; i < len; ++i) {
        char c = name[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok)
            return true;
    }
    /* Never seize loopback, primary station eth_wifi, Kensa USB eth_debug, or wired cplay* */
    if (!strcmp(name, "lo") || !strcmp(name, "eth_wifi") || !strcmp(name, "eth_debug") ||
        !strncmp(name, "cplay", 5)) {
        return true;
    }
    return false;
}

#include "ap_policy.inc"

static uint8_t freq_to_channel(const struct iw_freq *f)
{
    if (!f || f->m <= 0 || f->e < 0 || f->e > 9)
        return 0;
    uint64_t v = (uint32_t)f->m;
    for (int i = 0; i < f->e; ++i) {
        if (v > UINT64_MAX / 10u)
            return 0;
        v *= 10u;
    }
    if (v <= 196)
        return (uint8_t)v;
    uint64_t mhz = (v >= 1000000000ULL) ? (v / 1000000ULL) : (v >= 1000000ULL) ? (v / 1000ULL) : v;
    if (mhz >= 2412 && mhz <= 2472 && (mhz - 2412) % 5 == 0)
        return (uint8_t)(1 + (mhz - 2412) / 5);
    if (mhz == 2484)
        return 14;
    if (mhz >= 5180 && mhz <= 5825 && (mhz - 5000) % 5 == 0)
        return (uint8_t)((mhz - 5000) / 5);
    return 0;
}

static int scan_ap_netdev_once(const uint8_t target_mac[6], char out_name[IFNAMSIZ],
                               uint32_t *out_ifindex)
{
    memset(out_name, 0, IFNAMSIZ);
    *out_ifindex = 0;
    if (!valid_local_ap_mac(target_mac))
        return -1;

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;

    struct if_nameindex *list = if_nameindex();
    if (!list) {
        close(fd);
        return -1;
    }

    unsigned matches = 0;
    char found_name[IFNAMSIZ] = {0};
    uint32_t found_idx = 0;

    for (struct if_nameindex *it = list; it->if_index && it->if_name; ++it) {
        if (excluded_ap_ifname(it->if_name))
            continue;
        struct ifreq ifr = {0};
        snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", it->if_name);
        if (ioctl(fd, SIOCGIFHWADDR, &ifr) != 0)
            continue;
        if (ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER)
            continue;
        if (memcmp(ifr.ifr_hwaddr.sa_data, target_mac, 6) != 0)
            continue;
        if (ioctl(fd, SIOCGIFINDEX, &ifr) != 0 || ifr.ifr_ifindex <= 0)
            continue;
        if ((uint32_t)ifr.ifr_ifindex != it->if_index)
            continue;

        matches++;
        if (matches == 1) {
            snprintf(found_name, sizeof found_name, "%s", it->if_name);
            found_idx = (uint32_t)ifr.ifr_ifindex;
        }
    }

    if_freenameindex(list);
    close(fd);

    if (matches > 1)
        return -2; /* Ambiguous duplicate MAC: fail closed */
    if (matches == 1) {
        if (if_nametoindex(found_name) != found_idx)
            return 0; /* Mid-rename, retry */
        memcpy(out_name, found_name, IFNAMSIZ);
        *out_ifindex = found_idx;
        return 1;
    }
    return 0;
}

static void probe_ap_iface(const struct net_state *net, uint32_t *ifindex, uint8_t *is_up,
                           uint8_t *is_master, uint8_t *channel, uint8_t *has_ap_ip)
{
    *ifindex = 0;
    *is_up = 0;
    *is_master = 0;
    *channel = 0;
    *has_ap_ip = 0;
    if (!net->ifname[0] || excluded_ap_ifname(net->ifname))
        return;

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return;
    struct ifreq ifr = {0};
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", net->ifname);
    if (!ioctl(fd, SIOCGIFINDEX, &ifr) && ifr.ifr_ifindex > 0) {
        uint32_t cur_idx = (uint32_t)ifr.ifr_ifindex;
        if (net->ifindex && cur_idx != net->ifindex) {
            close(fd);
            return;
        }
        if (!ioctl(fd, SIOCGIFHWADDR, &ifr) && ifr.ifr_hwaddr.sa_family == ARPHRD_ETHER &&
            memcmp(ifr.ifr_hwaddr.sa_data, net->ap_mac, 6) == 0) {
            *ifindex = cur_idx;
            if (!ioctl(fd, SIOCGIFFLAGS, &ifr))
                *is_up = (ifr.ifr_flags & IFF_UP) ? 1 : 0;
            struct iwreq iwr = {0};
            snprintf(iwr.ifr_name, sizeof iwr.ifr_name, "%s", net->ifname);
            if (!ioctl(fd, SIOCGIWMODE, &iwr) && iwr.u.mode == IW_MODE_MASTER)
                *is_master = 1;
            memset(&iwr, 0, sizeof iwr);
            snprintf(iwr.ifr_name, sizeof iwr.ifr_name, "%s", net->ifname);
            if (!ioctl(fd, SIOCGIWFREQ, &iwr))
                *channel = freq_to_channel(&iwr.u.freq);
            memset(&ifr, 0, sizeof ifr);
            snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", net->ifname);
            if (!ioctl(fd, SIOCGIFADDR, &ifr)) {
                struct sockaddr_in sin = {0};
                memcpy(&sin, &ifr.ifr_addr, sizeof sin);
                if (sin.sin_family == AF_INET && sin.sin_addr.s_addr == htonl(0x0a000001u))
                    *has_ap_ip = 1;
            }
        }
    }
    close(fd);
}

static void probe_sta_eth_wifi(uint32_t *ifindex, uint8_t *is_up, uint8_t *has_ipv4)
{
    *ifindex = 0;
    *is_up = 0;
    *has_ipv4 = 0;

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return;
    struct ifreq ifr = {0};
    memcpy(ifr.ifr_name, "eth_wifi", sizeof "eth_wifi");
    if (!ioctl(fd, SIOCGIFINDEX, &ifr) && ifr.ifr_ifindex > 0) {
        *ifindex = (uint32_t)ifr.ifr_ifindex;
        if (!ioctl(fd, SIOCGIFFLAGS, &ifr))
            *is_up = (ifr.ifr_flags & IFF_UP) ? 1 : 0;
        memset(&ifr, 0, sizeof ifr);
        memcpy(ifr.ifr_name, "eth_wifi", sizeof "eth_wifi");
        if (!ioctl(fd, SIOCGIFADDR, &ifr)) {
            struct sockaddr_in sin = {0};
            memcpy(&sin, &ifr.ifr_addr, sizeof sin);
            if (sin.sin_family == AF_INET && sin.sin_addr.s_addr != 0)
                *has_ipv4 = 1;
        }
    }
    close(fd);
}

static bool netlink_ipv4_modify(unsigned ifindex, uint32_t addr_be, uint8_t prefix, bool add)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return false;
    struct timeval tv = {.tv_sec = 2};
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
        char buf[RTA_SPACE(4) * 2];
    } msg = {0};
    msg.h.nlmsg_len = NLMSG_LENGTH(sizeof msg.a);
    msg.h.nlmsg_type = add ? RTM_NEWADDR : RTM_DELADDR;
    msg.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (add ? (NLM_F_CREATE | NLM_F_REPLACE) : 0);
    msg.h.nlmsg_seq = 1;
    msg.a.ifa_family = AF_INET;
    msg.a.ifa_prefixlen = prefix;
    msg.a.ifa_scope = RT_SCOPE_UNIVERSE;
    msg.a.ifa_index = ifindex;

    for (int i = 0; i < 2; ++i) {
        struct rtattr *rta = (struct rtattr *)((char *)&msg + NLMSG_ALIGN(msg.h.nlmsg_len));
        rta->rta_type = i ? IFA_ADDRESS : IFA_LOCAL;
        rta->rta_len = RTA_LENGTH(4);
        memcpy(RTA_DATA(rta), &addr_be, 4);
        msg.h.nlmsg_len = NLMSG_ALIGN(msg.h.nlmsg_len) + RTA_LENGTH(4);
    }

    struct sockaddr_nl kern = {.nl_family = AF_NETLINK};
    bool ok = false;
    if (sendto(fd, &msg, msg.h.nlmsg_len, 0, (struct sockaddr *)&kern, sizeof kern) ==
        (ssize_t)msg.h.nlmsg_len) {
        char resp[1024] = {0};
        ssize_t n = recv(fd, resp, sizeof resp, 0);
        if (n >= (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
            const struct nlmsghdr *rh = (const struct nlmsghdr *)resp;
            if (NLMSG_OK(rh, n) && rh->nlmsg_type == NLMSG_ERROR) {
                const struct nlmsgerr *err = NLMSG_DATA(rh);
                ok =
                    (err->error == 0) || (!add && (err->error == -EADDRNOTAVAIL ||
                                                   err->error == -ENOENT || err->error == -ENODEV));
            }
        }
    }
    close(fd);
    return ok;
}

static void flush_stale_ipv4_on_iface(const char *ifname, unsigned ifindex)
{
    if (excluded_ap_ifname(ifname))
        return;
    size_t nlen = strlen(ifname);
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list))
        return;
    for (struct ifaddrs *it = list; it; it = it->ifa_next) {
        if (!it->ifa_name || !it->ifa_addr)
            continue;
        bool match = !strcmp(it->ifa_name, ifname) ||
                     (!strncmp(it->ifa_name, ifname, nlen) && it->ifa_name[nlen] == ':');
        if (!match)
            continue;
        if (it->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in sin = {0};
            memcpy(&sin, it->ifa_addr, sizeof sin);
            uint8_t prefix = 24;
            if (it->ifa_netmask && it->ifa_netmask->sa_family == AF_INET) {
                struct sockaddr_in mask = {0};
                memcpy(&mask, it->ifa_netmask, sizeof mask);
                uint32_t m = ntohl(mask.sin_addr.s_addr);
                prefix = 0;
                while (m & 0x80000000u) {
                    prefix++;
                    m <<= 1;
                }
            }
            daemon_log("Flushing stale IPv4 0x%08x/%u from %s",
                       (unsigned)ntohl(sin.sin_addr.s_addr), (unsigned)prefix, ifname);
            (void)netlink_ipv4_modify(ifindex, sin.sin_addr.s_addr, prefix, false);
        }
    }
    freeifaddrs(list);
}

static bool set_ap_iface_flags(const char *ifname, uint32_t expected_idx,
                               const uint8_t expected_mac[6], bool up)
{
    if (excluded_ap_ifname(ifname))
        return false;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    struct ifreq ifr = {0};
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", ifname);
    bool ok = false;
    if (!ioctl(fd, SIOCGIFINDEX, &ifr) && (uint32_t)ifr.ifr_ifindex == expected_idx &&
        !ioctl(fd, SIOCGIFHWADDR, &ifr) && ifr.ifr_hwaddr.sa_family == ARPHRD_ETHER &&
        memcmp(ifr.ifr_hwaddr.sa_data, expected_mac, 6) == 0 && !ioctl(fd, SIOCGIFFLAGS, &ifr)) {
        short target =
            up ? (short)(ifr.ifr_flags | IFF_UP | IFF_RUNNING) : (short)(ifr.ifr_flags & ~IFF_UP);
        if (ifr.ifr_flags != target) {
            ifr.ifr_flags = target;
            ok = (ioctl(fd, SIOCSIFFLAGS, &ifr) == 0);
        } else {
            ok = true;
        }
    }
    close(fd);
    return ok;
}

/* Some boots may deliver an already-open secondary interface. Only
 * quiesce the new bridge-owned master before admitting a phone or IP.
 * Refuse a live/addressed link and recheck identity on every mutation. */
static bool ap_quiesce_new_master(struct net_state *n, uint8_t channel, uint32_t idx, uint8_t up,
                                  uint8_t master, uint8_t observed)
{
    if (!channel || !up || !master || idx != n->ifindex || channel != observed ||
        !ap_owned_link(n, false))
        return false;
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list))
        return false;
    bool idle = true;
    for (struct ifaddrs *a = list; a; a = a->ifa_next) {
        if (!a->ifa_addr || !a->ifa_name || strcmp(a->ifa_name, n->ifname))
            continue;
        if (a->ifa_addr->sa_family == AF_INET)
            idle = false;
        if (a->ifa_addr->sa_family == AF_INET6 &&
            !IN6_IS_ADDR_LINKLOCAL(&((struct sockaddr_in6 *)a->ifa_addr)->sin6_addr))
            idle = false;
    }
    freeifaddrs(list);
    if (!idle || !set_ap_iface_flags(n->ifname, n->ifindex, n->ap_mac, false))
        return false;
    daemon_log("quiesced fresh secondary master before rename");
    return ap_owned_link(n, true);
}
static bool ap_prepare_link(struct net_state *n, uint64_t gen, uint8_t channel)
{
    if (!ap_owned_link(n, true)) {
        uint32_t idx = 0;
        uint8_t up = 0, master = 0, observed = 0, ip = 0;
        probe_ap_iface(n, &idx, &up, &master, &observed, &ip);
        if (ip || !ap_quiesce_new_master(n, channel, idx, up, master, observed))
            return false;
    }
    return ap_name_link(n, gen);
}

static void startup_crash_cleanup(void)
{
    int fd = open(k_addr_marker, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return;
    struct stat st = {0};
    char buf[96] = {0};
    ssize_t n = read(fd, buf, sizeof buf - 1);
    bool valid = syscall(SYS_fstat, fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
                 !(st.st_mode & 077) && n > 0;
    close(fd);
    if (valid) {
        unsigned idx = 0;
        char ifname[16] = {0};
        uint8_t mac[6] = {0};
        if (sscanf(buf, "%u %15s %02hhx:%02hhx:%02hhx:%02hhx:%02hhx:%02hhx", &idx, ifname, &mac[0],
                   &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]) == 8 &&
            idx > 0 && !excluded_ap_ifname(ifname) && valid_local_ap_mac(mac)) {
            char cur_name[IFNAMSIZ] = {0};
            if (if_indextoname(idx, cur_name) != NULL) {
                int sfd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                if (sfd >= 0) {
                    struct ifreq ifr = {0};
                    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", cur_name);
                    if (!ioctl(sfd, SIOCGIFHWADDR, &ifr) &&
                        ifr.ifr_hwaddr.sa_family == ARPHRD_ETHER &&
                        memcmp(ifr.ifr_hwaddr.sa_data, mac, 6) == 0) {
                        (void)netlink_ipv4_modify(idx, htonl(0x0a000001u), 24, false);
                    }
                    close(sfd);
                }
            }
        }
    }
    (void)unlink(k_addr_marker);
}

static bool child_alive(pid_t pid)
{
    if (pid <= 1)
        return false;
    siginfo_t info = {0};
    return waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT) == 0 && info.si_pid == 0;
}

/* Keep only known DHCP event names. Raw lines include client identifiers. */
static void dhcp_event(struct net_state *net, const char *event)
{
    if (!strcmp(event, "DHCPACK") && net->ack_events < UINT32_MAX)
        net->ack_events++;
    if (net->dhcp_events >= 64)
        return;
    net->dhcp_events++;
    const char *path = "/data/gr86-carplay/dhcp.log";
    owner_log_at(path, "DHCP tag=%u ifindex=%u event=%s", net->ap_tag, net->ifindex, event);
    daemon_log("DHCP tag=%u event=%s", net->ap_tag, event);
}

/* Linux prints the group in native order on this little-endian A14. */
static bool ap_mdns_joined(const struct net_state *n)
{
    FILE *f = fopen("/proc/net/igmp", "re");
    if (!f)
        return false;
    char line[192], name[IFNAMSIZ];
    bool here = false, joined = false;
    unsigned idx;
    char sep;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%u %15[^: \t] %c", &idx, name, &sep) == 3 && sep == ':') {
            here = idx == n->ifindex && !strcmp(name, n->ifname);
        } else if (here && !strncmp(line + strspn(line, " \t"), "FB0000E0", 8)) {
            joined = true;
            break;
        }
    }
    fclose(f);
    return joined;
}

static void monitor_ap_netdev(struct net_state *net, bool force)
{
    uint64_t now = mono_ms();
    if (!force && net->last_net_probe_ms && now - net->last_net_probe_ms < 1000)
        return;
    net->last_net_probe_ms = now;
    {
        bool joined = ap_mdns_joined(net);
        if (force || joined != net->mdns_joined) {
            daemon_log("net gen=%llu mdns_group=%u", (unsigned long long)net->trace.generation,
                       (unsigned)joined);
            net->mdns_joined = joined;
        }
    }
    uint32_t idx = 0;
    uint8_t up = 0, master = 0, ch = 0, ip = 0;
    probe_ap_iface(net, &idx, &up, &master, &ch, &ip);
    uint8_t dhcp = (net->dhcpd_pid > 1 && child_alive(net->dhcpd_pid)) ? 1 : 0;
    if (!net->obs_primed || idx != net->obs_ifindex || up != net->obs_up ||
        master != net->obs_master || ch != net->obs_ch || ip != net->obs_ip ||
        dhcp != net->obs_dhcp) {
        net->obs_primed = true;
        net->obs_ifindex = idx;
        net->obs_up = up;
        net->obs_master = master;
        net->obs_ch = ch;
        net->obs_ip = ip;
        net->obs_dhcp = dhcp;
        if (net->netdev_events++ < 64) {
            const char *path = "/data/gr86-carplay/dhcp.log";
            owner_log_at(path, "netdev tag=%u ifindex=%u up=%u master=%u ch=%u ip=%u dhcp=%u",
                         net->ap_tag, idx, up, master, ch, ip, dhcp);
            daemon_log("netdev tag=%u ifindex=%u up=%u master=%u ch=%u ip=%u dhcp=%u", net->ap_tag,
                       idx, up, master, ch, ip, dhcp);
        }
    }
}

static void dhcp_feed(struct net_state *net, const char *bytes, size_t n)
{
    static const char *const types[] = {"DHCPDISCOVER", "DHCPOFFER",   "DHCPREQUEST", "DHCPACK",
                                        "DHCPNAK",      "DHCPDECLINE", "DHCPRELEASE", "DHCPINFORM"};
    for (size_t i = 0; i < n; ++i) {
        char c = bytes[i];
        if (c == '\n') {
            net->dhcp_token_len = 0;
            net->dhcp_skip = false;
        } else if (!net->dhcp_skip) {
            if (c == ' ' || c == '\t' || c == '\r') {
                net->dhcp_token[net->dhcp_token_len] = 0;
                for (size_t j = 0; j < sizeof types / sizeof types[0]; ++j)
                    if (!strcmp(net->dhcp_token, types[j]))
                        dhcp_event(net, types[j]);
                net->dhcp_skip = true;
            } else if (c >= 'A' && c <= 'Z' && net->dhcp_token_len + 1 < sizeof net->dhcp_token) {
                net->dhcp_token[net->dhcp_token_len++] = c;
            } else
                net->dhcp_skip = true;
        }
    }
}

static void drain_dhcp(struct net_state *net)
{
    if (net->dhcpd_pipe < 0)
        return;
    char buf[512];
    for (unsigned i = 0; i < 128; ++i) {
        ssize_t n = read(net->dhcpd_pipe, buf, sizeof buf);
        if (n <= 0)
            break;
        dhcp_feed(net, buf, (size_t)n);
        secure_wipe(buf, sizeof buf);
    }
}

static void ap_network_stop(struct net_state *net)
{
    ap_counter_stop(&net->trace, net->ifindex);
    /* Child retirement is handled by the outer loop. */
    if (net->dhcpd_pid > 1 && !lease_store(LEASE_SYNC)) {
        daemon_log("Persistent DHCP lease sync failed");
        net->cleanup_failed = true;
    }
    net->dhcpd_pid = 0;
    if (net->dhcpd_pipe >= 0) {
        drain_dhcp(net);
        close(net->dhcpd_pipe);
        net->dhcpd_pipe = -1;
    }
    if (net->trace.generation)
        daemon_log("net gen=%llu dhcp_ack_events=%u", (unsigned long long)net->trace.generation,
                   net->ack_events);
    if (net->owns_addr && net->ifindex) {
        if (!ap_owned_link(net, false) ||
            !netlink_ipv4_modify(net->ifindex, htonl(0x0a000001u), 24, false))
            net->cleanup_failed = true;
        net->owns_addr = false;
    }
    if (net->ifname[0] && net->ifindex && net->trace.generation) {
        if (!set_ap_iface_flags(net->ifname, net->ifindex, net->ap_mac, false))
            net->cleanup_failed = true;
    }
    (void)unlink(k_addr_marker);
    if (net->runtime_dir[0]) {
        char p[128];
        const char *files[] = {"dhcpd.conf", "dhcpd.pid"};
        for (size_t i = 0; i < sizeof files / sizeof files[0]; ++i) {
            snprintf(p, sizeof p, "%s/%s", net->runtime_dir, files[i]);
            (void)unlink(p);
        }
        (void)rmdir(net->runtime_dir);
        net->runtime_dir[0] = 0;
    }
    memset(net->ifname, 0, sizeof net->ifname);
    memset(net->ap_mac, 0, sizeof net->ap_mac);
    net->ap_tag = UINT16_MAX;
    net->ifindex = 0;
}

static bool start_ipv4_dhcp(struct net_state *net, char *err_buf, size_t err_cap)
{
    if (!netlink_ipv4_modify(net->ifindex, htonl(0x0a000001u), 24, true)) {
        snprintf(err_buf, err_cap, "failed_to_assign_10.0.0.1/24");
        return false;
    }
    net->owns_addr = true;

    {
        int mfd = open(k_addr_marker, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (mfd >= 0) {
            char mbuf[80];
            int mlen = snprintf(mbuf, sizeof mbuf, "%u %s %02x:%02x:%02x:%02x:%02x:%02x\n",
                                net->ifindex, net->ifname, net->ap_mac[0], net->ap_mac[1],
                                net->ap_mac[2], net->ap_mac[3], net->ap_mac[4], net->ap_mac[5]);
            if (mlen > 0) {
                ssize_t ig = write(mfd, mbuf, (size_t)mlen);
                (void)ig;
            }
            (void)fsync(mfd);
            close(mfd);
        }
    }

    memcpy(net->runtime_dir, "/run/gr86-ap.XXXXXX", sizeof "/run/gr86-ap.XXXXXX");
    if (!mkdtemp(net->runtime_dir) || chmod(net->runtime_dir, 0700)) {
        snprintf(err_buf, err_cap, "mkdtemp_failed");
        return false;
    }
    char config[128], pidfile[128];
    snprintf(config, sizeof config, "%s/dhcpd.conf", net->runtime_dir);
    snprintf(pidfile, sizeof pidfile, "%s/dhcpd.pid", net->runtime_dir);
    if (!write_dhcp_config(config)) {
        snprintf(err_buf, err_cap, "dhcp_config_failed");
        return false;
    }

    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC | O_NONBLOCK)) {
        snprintf(err_buf, err_cap, "pipe_failed");
        return false;
    }
    pid_t child = fork();
    if (child == 0) {
        close(pipefd[0]);
        (void)dup2(pipefd[1], STDOUT_FILENO);
        (void)dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        (void)prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0);
        unsetenv("LD_PRELOAD");
        unsetenv("LD_AUDIT");
        umask(0077);
        char *const argv[] = {"/usr/sbin/dhcpd", "-4",  "-d",    "-cf",       config, "-lf",
                              AP_LEASES_PATH,    "-pf", pidfile, net->ifname, NULL};
        execv(argv[0], argv);
        _exit(127);
    }
    close(pipefd[1]);
    if (child < 0) {
        close(pipefd[0]);
        snprintf(err_buf, err_cap, "fork_dhcpd_failed");
        return false;
    }
    net->dhcp_token_len = net->dhcp_events = 0;
    net->dhcp_skip = false;
    net->dhcpd_pid = child;
    net->dhcpd_pipe = pipefd[0];

    return true;
}
