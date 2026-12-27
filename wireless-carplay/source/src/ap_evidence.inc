/* AP-only counters. No client address, DNS name, frame or payload survives
 * classification. ACK here means a packet flag, not proof of a session. */
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>

enum ap_event { A_ARP, A_DHCP, A_IP, A_ND, A_MDNS, A_SYN, A_SYNACK, A_ACK, A_RST, A_FIN, A_COUNT };
struct ap_counters {
    uint64_t generation;
    int socket;
    uint32_t seen[A_COUNT][2];
};
static const char *const ap_events[A_COUNT] = {"arp", "dhcp",   "ip",  "nd",  "mdns",
                                               "syn", "synack", "ack", "rst", "fin"};
static void ap_count(struct ap_counters *a, enum ap_event e, unsigned tx)
{
    uint32_t *total = &a->seen[e][tx];
    if (!*total)
        daemon_log("net gen=%llu %s first=%s", (unsigned long long)a->generation, tx ? "out" : "in",
                   ap_events[e]);
    if (*total < UINT32_MAX)
        (*total)++;
}
static unsigned ap_be16(const unsigned char *p)
{
    return ((unsigned)p[0] << 8) | p[1];
}
static void ap_classify(struct ap_counters *a, unsigned proto, const unsigned char *p, size_t size,
                        unsigned tx)
{
    if (proto == ETH_P_ARP) {
        if (size >= 8)
            ap_count(a, A_ARP, tx);
        return;
    }
    size_t off;
    unsigned next;
    if (proto == ETH_P_IP && size >= 20 && (p[0] >> 4) == 4) {
        off = 4u * (p[0] & 15u);
        if (off < 20 || size < off || ap_be16(p + 2) < off || (ap_be16(p + 6) & 0x1fff))
            return;
        if (size > ap_be16(p + 2))
            size = ap_be16(p + 2);
        next = p[9];
    } else if (proto == ETH_P_IPV6 && size >= 40 && (p[0] >> 4) == 6) {
        off = 40;
        if (size > 40 + ap_be16(p + 4))
            size = 40 + ap_be16(p + 4);
        next = p[6];
    } else
        return;
    ap_count(a, A_IP, tx);
    p += off;
    size -= off;
    if (next == IPPROTO_ICMPV6 && size && (p[0] == 135 || p[0] == 136))
        ap_count(a, A_ND, tx);
    if (size < 4)
        return;
    unsigned src = ap_be16(p), dst = ap_be16(p + 2);
    if (next == IPPROTO_UDP) {
        if ((src == 67 && dst == 68) || (src == 68 && dst == 67))
            ap_count(a, A_DHCP, tx);
        if (src == 5353 || dst == 5353)
            ap_count(a, A_MDNS, tx);
    } else if (next == IPPROTO_TCP && size >= 14 && (tx ? src : dst) == 7000) {
        unsigned f = p[13];
        if (f & 4)
            ap_count(a, A_RST, tx);
        else if (f & 2)
            ap_count(a, (f & 16) ? A_SYNACK : A_SYN, tx);
        else if (f & 1)
            ap_count(a, A_FIN, tx);
        else if (f & 16)
            ap_count(a, A_ACK, tx);
    }
}

static int ap_counter_open(uint32_t index)
{
    /* Protocol zero prevents observing any other interface before bind.
     * Limit delivery to AP ARP, IP control and transport headers. */
    if (!index)
        return -1;
    int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_PROTOCOL)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_ARP, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 8),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IP, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 34),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IPV6, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 54),
        BPF_STMT(BPF_RET | BPF_K, 0)};
    struct sock_fprog filter = {.len = sizeof code / sizeof *code, .filter = code};
    struct sockaddr_ll sa = {
        .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = (int)index};
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof filter) ||
        bind(fd, (const void *)&sa, sizeof sa)) {
        close(fd);
        return -1;
    }
    return fd;
}
static void ap_counter_read(struct ap_counters *a, uint32_t index)
{
    if (a->socket < 0 || !index)
        return;
    for (unsigned i = 0; i < 32; i++) {
        unsigned char header[54];
        struct sockaddr_ll sa = {0};
        socklen_t len = sizeof sa;
        ssize_t n = recvfrom(a->socket, header, sizeof header, MSG_DONTWAIT, (void *)&sa, &len);
        if (n <= 0)
            break;
        if (sa.sll_ifindex == (int)index)
            ap_classify(a, ntohs(sa.sll_protocol), header, (size_t)n,
                        sa.sll_pkttype == PACKET_OUTGOING);
        secure_wipe(header, sizeof header);
    }
}
static void ap_counter_stop(struct ap_counters *a, uint32_t index)
{
    if (!a->generation || a->socket < 0)
        return;
    ap_counter_read(a, index);
    struct tpacket_stats stats = {0};
    socklen_t len = sizeof stats;
    bool known = !getsockopt(a->socket, SOL_PACKET, PACKET_STATISTICS, &stats, &len);
    close(a->socket);
    a->socket = -1;
    daemon_log("net gen=%llu drops_known=%u drops=%u", (unsigned long long)a->generation,
               (unsigned)known, stats.tp_drops);
    for (size_t i = 0; i < A_COUNT; i++)
        daemon_log("net gen=%llu %s in=%u out=%u", (unsigned long long)a->generation, ap_events[i],
                   a->seen[i][0], a->seen[i][1]);
}
