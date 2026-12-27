#include <sys/file.h>

/* The stock A14 mDNS responder admits cplay* and wlan*. Give just the
 * disposable, bridge-confirmed secondary VIF a per-generation wlan name.
 * Never force a live interface down to make a rename succeed. */
static bool ap_owned_link(const struct net_state *n, bool down)
{
    if (!n->ifindex || excluded_ap_ifname(n->ifname) || !valid_local_ap_mac(n->ap_mac) ||
        (n->ap_tag != 1 && n->ap_tag != 2))
        return false;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    struct ifreq req = {0};
    memcpy(req.ifr_name, n->ifname, sizeof req.ifr_name);
    bool ok = !ioctl(fd, SIOCGIFINDEX, &req) && req.ifr_ifindex == (int)n->ifindex &&
              !ioctl(fd, SIOCGIFHWADDR, &req) && req.ifr_hwaddr.sa_family == ARPHRD_ETHER &&
              !memcmp(req.ifr_hwaddr.sa_data, n->ap_mac, 6) && !ioctl(fd, SIOCGIFFLAGS, &req) &&
              !(req.ifr_flags & IFF_LOOPBACK) && (!down || !(req.ifr_flags & IFF_UP));
    close(fd);
    return ok;
}

static bool ap_name_link(struct net_state *n, uint64_t gen)
{
    if (!gen || !ap_owned_link(n, true))
        return false;
    /* Index-directed RTM_NEWLINK avoids racing a recycled original name. */
    struct {
        struct nlmsghdr h;
        struct ifinfomsg i;
        struct rtattr attr;
        char name[IFNAMSIZ];
    } req = {.h = {.nlmsg_len = sizeof req,
                   .nlmsg_type = RTM_NEWLINK,
                   .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK,
                   .nlmsg_seq = 1},
             .i = {.ifi_index = (int)n->ifindex, .ifi_family = AF_UNSPEC},
             .attr = {.rta_type = IFLA_IFNAME, .rta_len = RTA_LENGTH(IFNAMSIZ)}};
    snprintf(req.name, sizeof req.name, "wlanCP%08x", (unsigned)(gen ^ (gen >> 32)));
    if (if_nametoindex(req.name))
        return false;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return false;
    struct timeval tv = {.tv_usec = 200000};
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    struct {
        struct nlmsghdr h;
        struct nlmsgerr e;
        char pad[128];
    } ack = {0};
    bool ok = !setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) &&
              sendto(fd, &req, sizeof req, 0, (void *)&kernel, sizeof kernel) == sizeof req &&
              recv(fd, &ack, sizeof ack, 0) >= (ssize_t)NLMSG_LENGTH(sizeof ack.e) &&
              ack.h.nlmsg_type == NLMSG_ERROR && ack.h.nlmsg_seq == 1 && !ack.e.error;
    close(fd);
    if (if_nametoindex(req.name) == n->ifindex)
        memcpy(n->ifname, req.name, sizeof req.name);
    return ok && !strcmp(n->ifname, req.name) && ap_owned_link(n, true);
}

/* DN has no wlan INPUT exceptions. Append narrow IPv4 rules to the filter
 * table without flushing or superseding explicit rejects. The generic
 * profile already permits WLAN output, and DN permits local output.
 * No forwarding, NAT, service discovery on station, or policy changes. */
static bool ap_rules(const char *name, bool add)
{
    if (strncmp(name, "wlanCP", 6) || strlen(name) != 14 ||
        strspn(name + 6, "0123456789abcdef") != 8)
        return false;
    const char *const scope[] = {
        "-s 10.0.0.0/24 -d 10.0.0.1 -p tcp -m multiport --dports 5001,6030,7000",
        "-s 10.0.0.0/24 -d 10.0.0.1 -p udp -m multiport --dports 5020,6000,6003,6011,6020,5353",
        "-s 10.0.0.0/24 -d 224.0.0.251 -p udp --dport 5353",
        "-s 10.0.0.0/24 -d 10.0.0.1 -p udp --sport 68 --dport 67",
        "-d 255.255.255.255 -p udp --sport 68 --dport 67"};
    int p[2];
    if (pipe2(p, O_CLOEXEC))
        return false;
    bool ok = dprintf(p[1], "*filter\n") > 0;
    for (size_t i = 0; ok && i < sizeof scope / sizeof *scope; i++)
        ok = dprintf(p[1], "-%c INPUT -i %s %s -j ACCEPT\n", add ? 'A' : 'D', name, scope[i]) > 0;
    ok = ok && dprintf(p[1], "COMMIT\n") > 0;
    close(p[1]);
    pid_t child = ok ? fork() : -1;
    if (child == 0) {
        if (dup2(p[0], STDIN_FILENO) < 0 || fcntl(STDIN_FILENO, F_SETFD, 0))
            _exit(126);
        /* A14's 1.6.0 restore frontend doesn't take the writer lock.
         * Serialize with ordinary iptables clients through COMMIT. */
        alarm(2);
        int lock = open("/run/xtables.lock", O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
        if (lock < 0 || flock(lock, LOCK_EX))
            _exit(125);
        execl("/usr/sbin/xtables-multi", "xtables-multi", "iptables-restore", "--noflush",
              (char *)0);
        _exit(127);
    }
    close(p[0]);
    int status = 0;
    if (child <= 0)
        return false;
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR)
            return false;
    return WIFEXITED(status) && !WEXITSTATUS(status);
}

/* The lease worker retires even on abrupt owner loss. It keeps neither
 * the bridge nor the selected/media descriptors alive. All blocking child
 * waits are confined here, outside the owner's event loop. */
static bool ap_policy_begin(struct net_state *n)
{
    if (!ap_owned_link(n, true))
        return false;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
        return false;
    pid_t pid = fork();
    if (!pid) {
        DIR *dir = opendir("/proc/self/fd");
        if (!dir)
            _exit(1);
        struct dirent *entry;
        while ((entry = readdir(dir))) {
            int fd = atoi(entry->d_name);
            if (fd > 2 && fd != pair[1] && fd != dirfd(dir))
                close(fd);
        }
        closedir(dir);
        if (!ap_owned_link(n, true) || !ap_rules(n->ifname, true))
            _exit(2);
        char c;
        if (send(pair[1], "R", 1, MSG_NOSIGNAL) == 1)
            while (recv(pair[1], &c, 1, 0) < 0 && errno == EINTR) {
            }
        _exit(ap_rules(n->ifname, false) ? 0 : 3);
    }
    close(pair[1]);
    if (pid < 0) {
        close(pair[0]);
        return false;
    }
    n->policy_pid = pid;
    n->policy_fd = pair[0];
    return true;
}

static int ap_policy_ready(struct net_state *n)
{
    char c = 0;
    ssize_t rc = recv(n->policy_fd, &c, 1, MSG_DONTWAIT | MSG_TRUNC);
    if (rc < 0 && (errno == EAGAIN || errno == EINTR))
        return 0;
    n->policy_applied = rc == 1 && c == 'R';
    return n->policy_applied && ap_owned_link(n, true) ? 1 : -1;
}

/* The normal owner-loss path is handled by the lease worker. If the
 * worker itself failed after committing, retire the exact known rules
 * from another short-lived process. Never wait in the main loop. */
static int ap_policy_retired(struct net_state *n, uint64_t deadline)
{
    int status = 0;
    pid_t rc = waitpid(n->policy_pid, &status, WNOHANG);
    if (rc == 0 || (rc < 0 && errno == EINTR))
        return mono_ms() < deadline ? 0 : -1;
    if (rc != n->policy_pid)
        return -1;
    n->policy_pid = 0;
    if (WIFEXITED(status) && !WEXITSTATUS(status))
        return 1;
    if (!n->policy_applied || mono_ms() >= deadline)
        return -1;
    n->policy_applied = false;
    pid_t cleanup = fork();
    if (!cleanup)
        _exit(ap_rules(n->ifname, false) ? 0 : 1);
    if (cleanup < 0)
        return -1;
    n->policy_pid = cleanup;
    return 0;
}
