/*
 * gr86-ap-cleanup - ExecStopPost crash-cleanup helper for secondary-VIF AP
 *
 * Reads /run/gr86-carplay-ap-address ("<ifindex> <ifname> <mac>\n").
 * Never touches primary station eth_wifi, loopback, eth_debug, or wired cplay*.
 * If the secondary VIF netdev still exists and matches the recorded locally
 * administered MAC, removes 10.0.0.1/24 via RTNETLINK; if the secondary VIF
 * was already unregistered by SME InterfaceDelReq, removes the marker cleanly.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

static const char k_marker[] = "/run/gr86-carplay-ap-address";

static bool excluded_ifname(const char *name)
{
    if (!name || !name[0])
        return true;
    if (!strcmp(name, "lo") || !strcmp(name, "eth_wifi") || !strcmp(name, "eth_debug") ||
        !strncmp(name, "cplay", 5)) {
        return true;
    }
    return false;
}

static bool remove_ap_ipv4(unsigned ifindex)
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
    msg.h.nlmsg_type = RTM_DELADDR;
    msg.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    msg.h.nlmsg_seq = 1;
    msg.a.ifa_family = AF_INET;
    msg.a.ifa_prefixlen = 24;
    msg.a.ifa_scope = RT_SCOPE_UNIVERSE;
    msg.a.ifa_index = ifindex;

    uint32_t addr_be = htonl(0x0a000001u);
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
                ok = (err->error == 0 || err->error == -EADDRNOTAVAIL || err->error == -ENOENT ||
                      err->error == -ENODEV);
            }
        }
    }
    close(fd);
    return ok;
}

int main(void)
{
    if (geteuid() != 0)
        return 1;
    int fd = open(k_marker, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : 1;

    struct stat st = {0};
    char buf[96] = {0};
    ssize_t n = read(fd, buf, sizeof buf - 1);
    bool valid = syscall(SYS_fstat, fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
                 !(st.st_mode & 077) && n > 1;
    close(fd);
    if (!valid)
        return 1;

    unsigned idx = 0;
    char ifname[16] = {0};
    uint8_t mac[6] = {0};
    if (sscanf(buf, "%u %15s %02hhx:%02hhx:%02hhx:%02hhx:%02hhx:%02hhx", &idx, ifname, &mac[0],
               &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]) != 8) {
        return 1;
    }
    if (!idx || excluded_ifname(ifname) || (mac[0] & 0x03u) != 0x02u) {
        return 1;
    }

    char cur_name[IFNAMSIZ] = {0};
    if (if_indextoname(idx, cur_name) == NULL) {
        if (errno != ENXIO)
            return 1;
        /* Secondary VIF was already unregistered by SME InterfaceDelReq */
        return unlink(k_marker) == 0 ? 0 : 1;
    }
    if (excluded_ifname(cur_name))
        return 1;

    int sfd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sfd < 0)
        return 1;
    struct ifreq ifr = {0};
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", cur_name);
    bool same_mac = !ioctl(sfd, SIOCGIFHWADDR, &ifr) && ifr.ifr_hwaddr.sa_family == ARPHRD_ETHER &&
                    memcmp(ifr.ifr_hwaddr.sa_data, mac, 6) == 0;
    close(sfd);

    if (same_mac && !remove_ap_ipv4(idx))
        return 1;
    return unlink(k_marker) == 0 ? 0 : 1;
}
