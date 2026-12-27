/* Attested secondary-VIF AP verification for carplayd receiver preload.
 * Queries gr86-ap-owner over @gr86.simple-ap-iface.v1 (authenticating root
 * gr86-ap-owner.service cgroup identity) and verifies the returned active
 * secondary AP {ifname, ifindex, ap_tag, locally-administered ap_mac} against
 * live kernel SIOCGIFINDEX, SIOCGIFFLAGS (IFF_UP), SIOCGIFHWADDR, and
 * SIOCGIWMODE (IW_MODE_MASTER). Fails closed on any mismatch. */
#define _GNU_SOURCE
#include "../src/simple_ap_wire.h"
#include "peer_identity.h"

#include <net/if.h>
#include <net/if_arp.h>
#include <linux/wireless.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static bool excluded_name(const char *name)
{
    if (!name || !name[0])
        return true;
    size_t len = strnlen(name, IFNAMSIZ);
    if (!len || len >= IFNAMSIZ)
        return true;
    if (!strcmp(name, "lo") || !strcmp(name, "eth_wifi") || !strcmp(name, "eth_debug") ||
        !strncmp(name, "cplay", 5)) {
        return true;
    }
    return false;
}

static bool verify_owner_peer(int fd)
{

    return gr86_peer_identity(fd, GR86_PEER_AP_OWNER);
}

static bool fetch_owner_attestation(simple_iface_attest_rep *out)
{
    const char *sock_name = SIMPLE_IFACE_SOCKET;

    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    size_t nlen = strnlen(sock_name, sizeof addr.sun_path - 2);
    if (!nlen)
        return false;
    memcpy(addr.sun_path + 1, sock_name, nlen);
    socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + nlen);

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    struct timeval tv = {.tv_usec = 200000};
    bool ok = !setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) &&
              !setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) &&
              !connect(fd, (const struct sockaddr *)&addr, alen) && verify_owner_peer(fd) &&
              recv(fd, out, sizeof *out, MSG_TRUNC) == (ssize_t)sizeof *out &&
              out->magic == SIMPLE_IFACE_MAGIC && out->version == SIMPLE_IFACE_VER;
    close(fd);
    return ok;
}

bool gr86_ap_owner_confirms_interface(const char *name, uint32_t index)
{
    if (!name || !index || excluded_name(name))
        return false;

    simple_iface_attest_rep att = {0};
    if (!fetch_owner_attestation(&att))
        return false;
    if (att.active != 1 || att.generation == 0 || att.ifindex != index || att.ap_tag == 0 ||
        att.ap_tag > 2 || (att.ap_mac[0] & 0x03u) != 0x02u ||
        !memchr(att.ifname, 0, sizeof att.ifname) || strcmp(att.ifname, name) != 0) {
        return false;
    }

    if (if_nametoindex(name) != index)
        return false;

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    struct ifreq req_idx = {0}, req_flg = {0}, req_mac = {0};
    struct iwreq wireless = {0};
    size_t nlen = strlen(name) + 1;
    memcpy(req_idx.ifr_name, name, nlen);
    memcpy(req_flg.ifr_name, name, nlen);
    memcpy(req_mac.ifr_name, name, nlen);
    memcpy(wireless.ifr_name, name, nlen);

    bool ok = !ioctl(fd, SIOCGIFINDEX, &req_idx) && (uint32_t)req_idx.ifr_ifindex == index &&
              !ioctl(fd, SIOCGIFFLAGS, &req_flg) && (req_flg.ifr_flags & IFF_UP) &&
              !ioctl(fd, SIOCGIFHWADDR, &req_mac) && req_mac.ifr_hwaddr.sa_family == ARPHRD_ETHER &&
              memcmp(req_mac.ifr_hwaddr.sa_data, att.ap_mac, 6) == 0 &&
              !ioctl(fd, SIOCGIWMODE, &wireless) && wireless.u.mode == IW_MODE_MASTER &&
              if_nametoindex(name) == index;
    close(fd);
    return ok;
}
