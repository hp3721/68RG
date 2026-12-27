/*
 * gr86-ap-owner (simple_ap_daemon.c) - Root Secondary-VIF AP & Wireless CarPlay Daemon
 *
 * Responsibilities:
 *  1. Connects to proc_tel's libcsr-nme-bridge.so (@gr86.simple-ap-bridge.v1, v2).
 *  2. Drives Linux networking strictly on the dynamically created secondary AP VIF:
 *     - Never assumes eth0 or eth_wifi; resolves the Linux netdev from the exact
 *       6-byte locally-administered MAC returned by CsrWifiSmeInterfaceAddCfm.
 *     - Leaves primary station eth_wifi (tag 0) and its dhclient untouched.
 *     - Sets IFF_UP, verifies MAC + unifi_sdio.ko WEXT IW_MODE_MASTER + channel.
 *     - Configures 10.0.0.1/24 via RTNETLINK and runs /usr/sbin/dhcpd on <ap_ifname>.
 *     - Tears down dhcpd and 10.0.0.1/24 BEFORE requesting AP stop + VIF deletion.
 *  3. Exposes @gr86.simple-ap-iface.v1 to carplayd's libgr86-carplay-receiver-owner.so.1
 *     so SocketGetInterfaceInfo promotes transport 1 -> 2 ONLY for the live attested
 *     secondary AP interface {generation, ifindex, ifname, ap_tag, ap_mac}.
 */
#define _GNU_SOURCE
#include "simple_ap_wire.h"
#include "../receiver/peer_identity.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/wireless.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include "../receiver/display_name.h"
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "../ui/media_notify.h"

static const char k_addr_marker[] = "/run/gr86-carplay-ap-address";

static volatile sig_atomic_t g_stopping;
static void on_signal(int sig)
{
    (void)sig;
    g_stopping = 1;
}

static void secure_wipe(void *p, size_t n)
{
    volatile unsigned char *b = (volatile unsigned char *)p;
    while (n--)
        *b++ = 0;
}

static uint64_t mono_ms(void)
{
    struct timespec ts = {0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000u);
}

static const char *daemon_log_path(void)
{
    return "/data/gr86-carplay/carplay.log";
}
#define daemon_log(...) owner_log_at(daemon_log_path(), __VA_ARGS__)
static void owner_log_at(const char *path, const char *fmt, ...)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd >= 0) {
        off_t sz = lseek(fd, 0, SEEK_END);
        if (sz > 65536) {
            if (ftruncate(fd, 0) < 0) { /* best-effort log cap */
            }
        }
        char line[256];
        uint64_t ms = mono_ms();
        int p = snprintf(line, sizeof line, "[%llu.%03llu] ", (unsigned long long)(ms / 1000u),
                         (unsigned long long)(ms % 1000u));
        if (p > 0 && (size_t)p < sizeof line) {
            va_list ap;
            va_start(ap, fmt);
            int b = vsnprintf(line + p, sizeof line - (size_t)p, fmt, ap);
            va_end(ap);
            if (b > 0) {
                size_t total = (size_t)p + (size_t)b;
                if (total >= sizeof line)
                    total = sizeof line - 1;
                if (line[total - 1] != '\n' && total + 1 < sizeof line)
                    line[total++] = '\n';
                ssize_t ig = write(fd, line, total);
                (void)ig;
            }
        }
        close(fd);
    }
}

/* ---------------- Peer Identity Verification ---------------------------- */

static bool read_proc_file(pid_t pid, const char *leaf, char *buf, size_t cap)
{
    char path[64];
    int n = snprintf(path, sizeof path, "/proc/%ld/%s", (long)pid, leaf);
    if (n <= 0 || (size_t)n >= sizeof path)
        return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;
    ssize_t got = read(fd, buf, cap - 1);
    close(fd);
    if (got <= 0)
        return false;
    buf[got] = 0;
    return true;
}

static bool verify_peer_bridge(int fd)
{
    struct ucred cred = {0};
    socklen_t len = sizeof cred;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) || len != sizeof cred)
        return false;
    if (cred.uid != 7000 || cred.gid != 7000)
        return false;
    char comm[32] = {0};
    return read_proc_file(cred.pid, "comm", comm, sizeof comm) && !strcmp(comm, "proc_tel\n");
}

static bool verify_peer_root(int fd)
{
    struct ucred cred = {0};
    socklen_t len = sizeof cred;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) || len != sizeof cred)
        return false;
    return cred.uid == 0;
}

static bool verify_peer_receiver(int fd)
{
    struct ucred cred = {0};
    socklen_t len = sizeof cred;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) || len != sizeof cred)
        return false;
    if (cred.uid != 0)
        return false;
    char comm[32] = {0};
    return read_proc_file(cred.pid, "comm", comm, sizeof comm) && !strcmp(comm, "carplayd\n");
}

/* ---------------- Policy Loading (/etc/gr86/carplay-ap-v1.conf) --------- */

struct ap_policy {
    uint8_t channel;
    uint8_t max_clients;
    char ssid_prefix[24];
};

static void load_policy(struct ap_policy *pol)
{
    *pol = (struct ap_policy){.channel = 6, .max_clients = 2, .ssid_prefix = "GR86"};
    const char *path = "/data/gr86-simple-ap/carplay-ap.conf";
    FILE *f = fopen(path, "re");
    if (!f)
        f = fopen("/etc/gr86/carplay-ap-v1.conf", "re");
    if (!f)
        return;
    char line[128];
    while (fgets(line, sizeof line, f)) {
        char *nl = strchr(line, '\n');
        if (nl)
            *nl = 0;
        char *eq = strchr(line, '=');
        if (!eq)
            continue;
        *eq++ = 0;
        if (!strcmp(line, "channel")) {
            unsigned long v = strtoul(eq, NULL, 10);
            if (v <= 165)
                pol->channel = (uint8_t)v;
        } else if (!strcmp(line, "max_clients")) {
            unsigned long v = strtoul(eq, NULL, 10);
            if (v >= 1 && v <= 8)
                pol->max_clients = (uint8_t)v;
        } else if (!strcmp(line, "ssid_suffix") || !strcmp(line, "ssid")) {
            size_t n = strnlen(eq, sizeof pol->ssid_prefix - 1);
            if (n > 0) {
                memset(pol->ssid_prefix, 0, sizeof pol->ssid_prefix);
                memcpy(pol->ssid_prefix, eq, n);
            }
        }
    }
    fclose(f);
}

static bool random_bytes(void *out, size_t len)
{
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, (unsigned char *)out + got, len - got);
        if (n <= 0) {
            close(fd);
            return false;
        }
        got += (size_t)n;
    }
    close(fd);
    return true;
}

static const char wpa2_alphabet[] = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
static bool generate_wpa2_key(char out[64], size_t length)
{
    if (length < 12 || length > 63)
        length = 20;
    uint8_t rnd[64];
    if (!random_bytes(rnd, length)) {
        secure_wipe(rnd, sizeof rnd);
        return false;
    }
    memset(out, 0, 64);
    for (size_t i = 0; i < length; ++i)
        out[i] = wpa2_alphabet[rnd[i] % (sizeof wpa2_alphabet - 1)];
    secure_wipe(rnd, sizeof rnd);
    return true;
}

#include "ap_identity.inc"
#include "ap_dhcp.inc"
#include "ap_network.inc"

static int bind_abstract(const char *name, int type, int backlog)
{
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    size_t n = strnlen(name, sizeof addr.sun_path - 2);
    memcpy(addr.sun_path + 1, name, n);
    socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
    int fd = socket(AF_UNIX, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    if (bind(fd, (struct sockaddr *)&addr, alen) || listen(fd, backlog)) {
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_bridge(void)
{
    const char *name = SIMPLE_BRIDGE_SOCKET;
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    size_t n = strnlen(name, sizeof addr.sun_path - 2);
    memcpy(addr.sun_path + 1, name, n);
    socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    struct timeval tv = {.tv_sec = 2};
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (connect(fd, (struct sockaddr *)&addr, alen) || !verify_peer_bridge(fd)) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool bridge_rpc(int *bridge_fd, const simple_bridge_req *req, simple_bridge_rep *rep)
{
    if (*bridge_fd < 0)
        *bridge_fd = connect_bridge();
    if (*bridge_fd < 0)
        return false;
    if (send(*bridge_fd, req, sizeof *req, MSG_NOSIGNAL) != (ssize_t)sizeof *req ||
        recv(*bridge_fd, rep, sizeof *rep, MSG_TRUNC) != (ssize_t)sizeof *rep ||
        rep->magic != SIMPLE_BRIDGE_MAGIC || rep->version != SIMPLE_BRIDGE_VER) {
        close(*bridge_fd);
        *bridge_fd = -1;
        return false;
    }
    return true;
}

/* ---------------- CarPlay Media Lease & 5703 Credential Helpers --------- */

struct media_slot {
    int fd;
    uint64_t id;
    char name[128];
    bool created;
    bool active;
};

struct media_tracker {
    struct gr86_label label;
    int listener;
    uint64_t generation;
    uint32_t ifindex;
    bool setup_phase;
    bool reported_active;
    bool acknowledged;
    uint64_t grace_end;
    struct media_slot slots[GR86_MEDIA_LIMIT];
};

static void media_init(struct media_tracker *m)
{
    memset(m, 0, sizeof *m);
    m->listener = -1;
    for (unsigned i = 0; i < GR86_MEDIA_LIMIT; ++i)
        m->slots[i].fd = -1;
}

static void media_publish(struct media_tracker *m, bool active)
{
    if (active == m->reported_active)
        return;
    m->reported_active = active;
    daemon_log("receiver gen=%llu active=%u", (unsigned long long)m->generation, (unsigned)active);
    gr86_media_notify(active);
    if (active && gr86_media_fd >= 0 && m->label.serial) {
        const char *only = NULL;
        for (unsigned i = 0; i < GR86_MEDIA_LIMIT; i++)
            if (m->slots[i].active) {
                if (only)
                    return; /* ambiguous */
                only = m->slots[i].name;
            }
        if (only && gr86_displayable(only)) {
            strcpy(m->label.name, only);
            if (send(gr86_media_fd, &m->label, sizeof m->label, MSG_DONTWAIT | MSG_NOSIGNAL) !=
                sizeof m->label)
                daemon_log("receiver display name unavailable");
        }
    }
}

static void media_close(struct media_tracker *m)
{
    media_publish(m, false);
    if (m->listener >= 0)
        close(m->listener);
    m->listener = -1;
    for (unsigned i = 0; i < GR86_MEDIA_LIMIT; ++i) {
        if (m->slots[i].fd >= 0)
            close(m->slots[i].fd);
        m->slots[i].fd = -1;
        m->slots[i].created = m->slots[i].active = false;
    }
    m->setup_phase = false;
    memset(&m->label, 0, sizeof m->label);
    m->acknowledged = false;
    m->grace_end = 0;
}

static bool media_open(struct media_tracker *m, uint64_t gen, uint32_t ifindex)
{
    media_close(m);
    if (!gen || !ifindex)
        return false;
    const char *name = GR86_MEDIA_SOCKET;
    m->listener = bind_abstract(name, SOCK_SEQPACKET, GR86_MEDIA_LIMIT);
    if (m->listener < 0)
        return false;
    m->generation = gen;
    m->ifindex = ifindex;
    m->setup_phase = true;
    return true;
}

static void media_drain(struct media_tracker *m)
{
    while (m->listener >= 0) {
        int c = accept4(m->listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (c < 0)
            break;
        int slot = -1;
        for (unsigned i = 0; i < GR86_MEDIA_LIMIT; ++i)
            if (m->slots[i].fd < 0) {
                slot = (int)i;
                break;
            }
        if (slot < 0 || !verify_peer_receiver(c))
            close(c);
        else
            m->slots[slot] = (struct media_slot){.fd = c};
    }
    for (unsigned i = 0; i < GR86_MEDIA_LIMIT; ++i) {
        if (m->slots[i].fd < 0)
            continue;
        for (unsigned k = 0; k < 4; ++k) {
            struct {
                gr86_media_msg header;
                char name[128];
            } msg = {0};
            ssize_t n = recv(m->slots[i].fd, &msg, sizeof msg, MSG_DONTWAIT | MSG_TRUNC);
            gr86_media_msg pkt = msg.header;
            bool named = n == sizeof msg && pkt.command == GR86_RECEIVER_START;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                break;
            if ((!named && n != (ssize_t)sizeof pkt) || pkt.magic != GR86_MEDIA_MAGIC ||
                pkt.reserved || !pkt.lifetime || pkt.ifindex != m->ifindex) {
                close(m->slots[i].fd);
                m->slots[i].fd = -1;
                m->slots[i].created = m->slots[i].active = false;
                break;
            }
            if (!m->slots[i].created && pkt.command == GR86_RECEIVER_CREATE && m->setup_phase) {
                m->slots[i].id = pkt.lifetime;
                m->slots[i].created = true;
                daemon_log("receiver gen=%llu CREATE", (unsigned long long)m->generation);
            } else if (m->slots[i].created && pkt.lifetime == m->slots[i].id &&
                       pkt.command == GR86_RECEIVER_CREATE) {
                /* Duplicate idempotent CREATE before START is valid per receiver_lifetime.c */
            } else if (m->slots[i].created && pkt.lifetime == m->slots[i].id &&
                       pkt.command == GR86_RECEIVER_START &&
                       (m->setup_phase || m->slots[i].active)) {
                if (!m->slots[i].active)
                    daemon_log("Receiver media START observed");
                if (named && !m->slots[i].active && gr86_displayable(msg.name))
                    strcpy(m->slots[i].name, msg.name);
                m->slots[i].active = true;
            } else {
                close(m->slots[i].fd);
                m->slots[i].fd = -1;
                m->slots[i].created = m->slots[i].active = false;
                break;
            }
        }
    }
}

static bool media_keep_alive(struct media_tracker *m, int selected_fd, bool *any_active)
{
    if (gr86_media_revoked()) {
        daemon_log("receiver UI lease withdrawn");
        return false;
    }
    if (m->grace_end && mono_ms() >= m->grace_end) {
        daemon_log("Receiver handover expired");
        return false;
    }
    media_drain(m);
    if (m->setup_phase) {
        struct pollfd p = {.fd = selected_fd, .events = POLLIN | POLLHUP | POLLERR};
        int st = selected_fd < 0 ? -1 : poll(&p, 1, 0);
        if (st != 0 && !(selected_fd >= 0 && st < 0 && errno == EINTR)) {
            media_drain(m);
            /* Only an existing peer-verified CREATE may finish. Explicit
             * cancellation, owner failure before ACK and new clients fail closed. */
            char reason;
            bool hangup = st > 0 && (p.revents & POLLHUP) && !(p.revents & (POLLERR | POLLNVAL)) &&
                          recv(selected_fd, &reason, 1, MSG_DONTWAIT) == 0;
            bool creating = false, active_now = false;
            for (unsigned i = 0; i < GR86_MEDIA_LIMIT; i++) {
                creating |= m->slots[i].fd >= 0 && m->slots[i].created;
                active_now |= m->slots[i].active;
            }
            if (hangup && m->acknowledged && creating && !active_now && !m->grace_end) {
                m->grace_end = mono_ms() + 5000;
                if (m->listener >= 0) {
                    close(m->listener);
                    m->listener = -1;
                }
                for (unsigned i = 0; i < GR86_MEDIA_LIMIT; i++)
                    if (m->slots[i].fd >= 0 && !m->slots[i].created) {
                        close(m->slots[i].fd);
                        m->slots[i].fd = -1;
                    }
                daemon_log("Receiver CREATE pending at route withdrawal");
            }
            if (m->grace_end && creating && !active_now && mono_ms() < m->grace_end)
                return true;
            if (m->grace_end && !active_now)
                return false;
            m->grace_end = 0;
            m->setup_phase = false;
            if (m->listener >= 0) {
                close(m->listener);
                m->listener = -1;
            }
            for (unsigned i = 0; i < GR86_MEDIA_LIMIT; ++i) {
                if (m->slots[i].fd >= 0 && !m->slots[i].active) {
                    close(m->slots[i].fd);
                    m->slots[i].fd = -1;
                    m->slots[i].created = false;
                }
            }
        }
    }
    bool active = false;
    for (unsigned i = 0; i < GR86_MEDIA_LIMIT; ++i)
        if (m->slots[i].fd >= 0 && m->slots[i].active)
            active = true;
    media_publish(m, active);
    if (any_active)
        *any_active = active;
    return m->setup_phase || active;
}

enum radio_phase {
    RADIO_IDLE,
    START_REPLY,
    WAIT_RADIO,
    FIND_VIF,
    WAIT_MASTER,
    WAIT_DHCP,
    RADIO_READY,
    STOP_CHILD,
    STOP_KILL,
    STOP_REPLY,
    WAIT_STOP,
    WAIT_POLICY,
    REMOVE_POLICY
};
enum claim_phase { NO_CLAIM, READ_REQUEST, CHECK_HEALTH, WAIT_NETWORK, WRITE_SNAPSHOT, READ_ACK };
struct claim_io {
    int fd;
    enum claim_phase phase;
    bool repeat;
    size_t used, length;
    uint64_t deadline;
    uint8_t req[CP_CREDENTIAL_REQUEST_BYTES];
    uint8_t resp[CP_CREDENTIAL_RESPONSE_MAX];
    uint8_t ack[CP_CREDENTIAL_ACK_BYTES];
};

struct daemon_ctx;
struct ap_adapter {
    enum simple_owner_mode mode;
    bool (*still_selected)(const struct daemon_ctx *);
    bool (*prepare_receiver)(struct daemon_ctx *);
    void (*release)(struct daemon_ctx *);
};

struct daemon_ctx {
    const struct ap_adapter *adapter;
    int bridge_fd;
    int ctl_listener;
    int iface_listener;
    int ready_listener;
    int select_listener;
    int claim_listener;

    enum simple_owner_mode mode;
    bool ap_dataplane_ready, iface_ready, stable;
    bool wireless;
    struct claim_io claim;
    enum radio_phase phase;
    uint64_t deadline, next_status, rpc_end;
    bool rpc_pending;
    char dhcp_output[4096];
    size_t dhcp_used;
    uint64_t generation;
    uint8_t live_channel;
    int identity_fd;
    char ssid[33];
    char passphrase[64];
    char detail[96];

    uint64_t select_end;
    int carplay_sel_fd;
    gr86_ap_selection_msg carplay_sel;
    struct media_tracker media;
    struct net_state net;
};

#include "ap_admission.inc"

static void serve_iface_attestation(struct daemon_ctx *d)
{
    if (d->iface_listener < 0)
        return;
    for (;;) {
        int cfd = accept4(d->iface_listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (cfd < 0)
            break;
        if (verify_peer_receiver(cfd)) {
            simple_iface_attest_rep rep = {
                .magic = SIMPLE_IFACE_MAGIC,
                .version = SIMPLE_IFACE_VER,
                .active = (d->iface_ready && d->net.ifindex != 0 && d->net.ifname[0]) ? 1u : 0u,
                .generation = d->iface_ready ? d->generation : 0u,
                .ifindex = d->iface_ready ? d->net.ifindex : 0u,
                .ap_tag = d->iface_ready ? d->net.ap_tag : UINT16_MAX};
            if (rep.active) {
                memcpy(rep.ap_mac, d->net.ap_mac, sizeof rep.ap_mac);
                memcpy(rep.ifname, d->net.ifname, sizeof rep.ifname);
            }
            (void)send(cfd, &rep, sizeof rep, MSG_NOSIGNAL | MSG_DONTWAIT);
        }
        close(cfd);
    }
}

static void drain_ready_marker(int ready_fd)
{
    if (ready_fd < 0)
        return;
    for (;;) {
        int p = accept4(ready_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (p < 0)
            break;
        close(p);
    }
}

#include "ap_session.inc"

static void build_ctl_status(struct daemon_ctx *d, simple_ctl_rep *rep, bool ok_flag)
{
    memset(rep, 0, sizeof *rep);
    rep->magic = SIMPLE_CTL_MAGIC;
    rep->version = SIMPLE_CTL_VER;
    rep->ok = ok_flag ? 1 : 0;
    rep->owner_mode = (uint32_t)d->mode;
    rep->generation = d->generation;

    memcpy(rep->ap_ifname, d->net.ifname, sizeof rep->ap_ifname);
    rep->ap_tag = d->net.ifname[0] ? d->net.ap_tag : UINT16_MAX;
    memcpy(rep->ap_mac, d->net.ap_mac, sizeof rep->ap_mac);

    probe_ap_iface(&d->net, &rep->ifindex, &rep->if_up, &rep->if_master, &rep->live_channel,
                   &rep->ipv4_ready);
    if (d->live_channel && !rep->live_channel)
        rep->live_channel = d->live_channel;

    probe_sta_eth_wifi(&rep->sta_ifindex, &rep->sta_up, &rep->sta_has_ipv4);

    rep->dhcpd_pid =
        (d->net.dhcpd_pid > 1 && child_alive(d->net.dhcpd_pid)) ? (uint32_t)d->net.dhcpd_pid : 0;

    if (admission_open(d) && !projection_alive()) {
        withdraw_offer(d);
        snprintf(d->detail, sizeof d->detail, "waiting_for_selected_owner");
    }
    bool media_act = false;
    for (unsigned i = 0; i < GR86_MEDIA_LIMIT; ++i)
        if (d->media.slots[i].fd >= 0 && d->media.slots[i].active)
            media_act = true;
    rep->media_active = media_act ? 1 : 0;

    memcpy(rep->active_ssid, d->ssid, sizeof rep->active_ssid);
    snprintf(rep->active_passphrase, sizeof rep->active_passphrase, "%s",
             d->passphrase[0] ? "<redacted>" : "");
    snprintf(rep->owner_detail, sizeof rep->owner_detail, "%s", d->detail);

    simple_bridge_req sreq = {
        .magic = SIMPLE_BRIDGE_MAGIC, .version = SIMPLE_BRIDGE_VER, .op = BRIDGE_OP_STATUS};
    rep->bridge_connected =
        !d->rpc_pending && d->phase == RADIO_IDLE && bridge_rpc(&d->bridge_fd, &sreq, &rep->bridge)
            ? 1
            : 0;
    rep->carplay_ready_listening =
        admission_open(d) && rep->bridge_connected && idle_bridge(&rep->bridge);
}

static void handle_ctl_client(struct daemon_ctx *d)
{
    int cfd = accept4(d->ctl_listener, NULL, NULL, SOCK_CLOEXEC);
    if (cfd < 0)
        return;
    struct timeval tv = {.tv_sec = 2};
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (!verify_peer_root(cfd)) {
        close(cfd);
        return;
    }

    simple_ctl_req req = {0};
    ssize_t n = recv(cfd, &req, sizeof req, MSG_TRUNC);
    if (n == (ssize_t)sizeof req && req.magic == SIMPLE_CTL_MAGIC &&
        req.version == SIMPLE_CTL_VER) {
        simple_ctl_rep rep = {0};
        bool ok = true;
        if (req.op == CTL_OP_STATUS) {
            ok = true;
        } else if (req.op == CTL_OP_START) {
            ok = false; /* Start only on selected Bluetooth sessions. */
            daemon_log("Manual AP start disabled");
        } else if (req.op == CTL_OP_STOP) {
            ok = teardown_active_session(d, "cli_stop");
        } else {
            ok = false;
        }
        build_ctl_status(d, &rep, ok);
        (void)send(cfd, &rep, sizeof rep, MSG_NOSIGNAL);
        secure_wipe(&rep, sizeof rep);
    }
    secure_wipe(&req, sizeof req);
    close(cfd);
}

#include "carplay_adapter.inc"

int main(int argc, char **argv)
{
    if (geteuid() != 0)
        return 2;
    struct sigaction sa = {.sa_handler = on_signal};
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    startup_crash_cleanup();

    struct daemon_ctx d;
    memset(&d, 0, sizeof d);
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "--wireless")))
        return 2;
    d.wireless = argc == 2;
    d.claim.fd = -1;
    d.bridge_fd = -1;
    d.carplay_sel_fd = -1;
    d.net.policy_fd = d.net.trace.socket = -1;
    d.net.dhcpd_pipe = -1;
    d.net.ap_tag = UINT16_MAX;
    media_init(&d.media);
    snprintf(d.detail, sizeof d.detail, "waiting_for_proc_tel_bridge");

    const char *ctl_sock = SIMPLE_CTL_SOCKET;
    const char *iface_sock = SIMPLE_IFACE_SOCKET;
    const char *ready_sock = CP_AP_READY_SOCKET;
    const char *sel_sock = GR86_AP_SELECTION_SOCKET;
    const char *claim_sock = CP_CREDENTIAL_SOCKET;

    d.ctl_listener = bind_abstract(ctl_sock, SOCK_SEQPACKET, 4);
    d.iface_listener = bind_abstract(iface_sock, SOCK_SEQPACKET, 8);
    if (d.ctl_listener < 0 || d.iface_listener < 0) {
        daemon_log("FATAL: could not bind @%s or @%s errno=%d", ctl_sock, iface_sock, errno);
        if (d.ctl_listener >= 0)
            close(d.ctl_listener);
        if (d.iface_listener >= 0)
            close(d.iface_listener);
        return 2;
    }

    d.identity_fd = open_identity();
    if (d.identity_fd < 0) {
        daemon_log("AP identity unavailable, discovery withheld");
        close(d.ctl_listener);
        close(d.iface_listener);
        return 2;
    }
    if (!lease_store(LEASE_INIT)) {
        daemon_log("AP lease store unavailable, discovery withheld");
        close(d.identity_fd);
        close(d.ctl_listener);
        close(d.iface_listener);
        return 2;
    }
    daemon_log("AP identity verified");
    d.ready_listener = -1;
    d.select_listener = -1;
    d.claim_listener = -1;

    daemon_log("gr86-ap-owner started (ctl=@%s iface=@%s)", ctl_sock, iface_sock);

    for (;;) {
        reap_cancelled();
        if (g_stopping) {
            cancel_health();
            if (d.mode == OWNER_MODE_IDLE && !health.child)
                break;
            if (d.mode != OWNER_MODE_STOPPING)
                teardown_active_session(&d, "daemon_shutdown");
        }
        if (d.select_listener < 0 && !blocked && mono_ms() >= next_probe)
            d.select_listener = bind_abstract(sel_sock, SOCK_SEQPACKET, 2);
        if (d.mode == OWNER_MODE_IDLE && d.carplay_sel_fd >= 0 &&
            !(d.select_end ? advance_selection(&d) : selected_live(&d)))
            forget_pending(&d);
        if (!g_stopping) {
            refresh_offer(&d, claim_sock, ready_sock);
        }

        if (d.phase != WAIT_DHCP)
            drain_dhcp(&d.net);
        ap_counter_read(&d.net.trace, d.net.ifindex);
        if (d.net.policy_fd >= 0 && d.phase != WAIT_POLICY) {
            struct pollfd watch = {d.net.policy_fd, POLLIN, 0};
            if (poll(&watch, 1, 0) > 0)
                teardown_active_session(&d, "network_policy_lost");
        }
        if (d.mode == OWNER_MODE_CARPLAY && !d.ap_dataplane_ready && !selected_live(&d))
            teardown_active_session(&d, "selection_withdrawn_during_start");
        if (!advance_radio(&d)) {
            daemon_log("Radio or network phase failed (%u)", (unsigned)d.phase);
            if (d.rpc_pending)
                drop_rpc(&d);
            if (d.mode == OWNER_MODE_STOPPING)
                retired(&d, NULL);
            else
                teardown_active_session(&d, "radio_failed");
        }
        if (!claim_step(&d)) {
            bool fail = !d.claim.repeat && d.claim.phase != READ_REQUEST;
            close_claim(&d);
            if (fail)
                teardown_active_session(&d, "claim_failed");
        }
        if (d.ap_dataplane_ready)
            monitor_ap_netdev(&d.net, false);
        drain_ready_marker(d.ready_listener);
        serve_iface_attestation(&d);

        if (d.ap_dataplane_ready) {
            if (!media_keep_alive(&d.media, d.carplay_sel_fd, NULL)) {
                teardown_active_session(&d, "carplay_session_ended");
            } else if (d.media.reported_active) {
                /* Stop observing headers as soon as the receiver starts. */
                ap_counter_stop(&d.net.trace, d.net.ifindex);
            }
            if (d.ap_dataplane_ready && d.net.dhcpd_pid > 1 && !child_alive(d.net.dhcpd_pid)) {
                teardown_active_session(&d, "dhcpd_exited");
            }
        }

        struct pollfd fds[GR86_MEDIA_LIMIT + 16];
        unsigned nfds = 0;
        fds[nfds++] = (struct pollfd){.fd = d.ctl_listener, .events = POLLIN};
        fds[nfds++] = (struct pollfd){.fd = d.iface_listener, .events = POLLIN};
        fds[nfds++] = (struct pollfd){.fd = d.ready_listener, .events = POLLIN};
        fds[nfds++] = (struct pollfd){
            .fd = (admission_open(&d) && d.carplay_sel_fd < 0) ? d.select_listener : -1,
            .events = POLLIN};
        fds[nfds++] = (struct pollfd){
            .fd = (!d.select_end && d.claim.fd < 0 && d.carplay_sel_fd >= 0 &&
                   (d.mode == OWNER_MODE_IDLE ||
                    (d.mode == OWNER_MODE_CARPLAY &&
                     (!d.ap_dataplane_ready || (d.media.setup_phase && !d.media.grace_end)))))
                      ? d.claim_listener
                      : -1,
            .events = POLLIN};
        fds[nfds++] = (struct pollfd){.fd = (d.mode == OWNER_MODE_IDLE ||
                                             (d.mode == OWNER_MODE_CARPLAY && !d.media.grace_end &&
                                              (!d.ap_dataplane_ready || d.media.setup_phase)))
                                                ? d.carplay_sel_fd
                                                : -1,
                                      .events = POLLIN | POLLHUP | POLLERR};
        fds[nfds++] =
            (struct pollfd){d.claim.fd, d.claim.phase == WRITE_SNAPSHOT ? POLLOUT : POLLIN, 0};
        fds[nfds++] = (struct pollfd){d.rpc_pending ? d.bridge_fd : -1, POLLIN, 0};
        fds[nfds++] = (struct pollfd){d.net.dhcpd_pipe, POLLIN, 0};
        fds[nfds++] = (struct pollfd){health.pipe, POLLIN, 0};
        fds[nfds++] = (struct pollfd){d.net.policy_fd, POLLIN, 0};
        fds[nfds++] = (struct pollfd){d.net.trace.socket, POLLIN, 0};
        fds[nfds++] = (struct pollfd){gr86_media_fd, POLLIN, 0};
        if (d.ap_dataplane_ready) {
            if (d.media.listener >= 0)
                fds[nfds++] = (struct pollfd){.fd = d.media.listener, .events = POLLIN};
            for (unsigned i = 0; i < GR86_MEDIA_LIMIT && nfds < 40; ++i)
                if (d.media.slots[i].fd >= 0)
                    fds[nfds++] = (struct pollfd){.fd = d.media.slots[i].fd,
                                                  .events = POLLIN | POLLHUP | POLLERR};
        }

        int timeout = d.phase != RADIO_IDLE && d.phase != RADIO_READY ? 50 : 200;
        if (health.child)
            timeout = 20;
        if (d.claim.phase == CHECK_HEALTH && !health.child)
            timeout = 0;
        if (d.claim.phase == WAIT_NETWORK && d.ap_dataplane_ready)
            timeout = 0;
        int rc = poll(fds, nfds, timeout);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            g_stopping = 1;
            continue;
        }
        if (g_stopping)
            continue;
        if (fds[0].revents & POLLIN)
            handle_ctl_client(&d);
        if (fds[1].revents & POLLIN)
            serve_iface_attestation(&d);
        if (fds[2].revents & POLLIN)
            drain_ready_marker(d.ready_listener);
        if ((fds[3].revents & POLLIN) && admission_open(&d))
            handle_carplay_selection(&d);
        if ((fds[4].revents & POLLIN) && d.claim.fd < 0 && d.claim_listener >= 0 &&
            d.carplay_sel_fd >= 0) {
            serve_carplay_credential_claim(&d);
        }
    }

    teardown_active_session(&d, "daemon_shutdown");
    if (d.ready_listener >= 0)
        close(d.ready_listener);
    if (d.claim_listener >= 0)
        close(d.claim_listener);
    if (d.select_listener >= 0)
        close(d.select_listener);
    if (d.iface_listener >= 0)
        close(d.iface_listener);
    if (d.ctl_listener >= 0)
        close(d.ctl_listener);
    if (d.bridge_fd >= 0)
        close(d.bridge_fd);
    close(d.identity_fd);
    return 0;
}
