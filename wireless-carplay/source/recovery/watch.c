#define _GNU_SOURCE
#include "recovery.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

/* No radio, process control or module access. Only the TEL adapter can
 * submit a station request. This process is the sole ticket writer. */
#define SECOND 1000000ULL
#define MAX_XCD (16u * 1024 * 1024)
#define SLOTS 4
static volatile sig_atomic_t stopping;
static void stop(int signo)
{
    (void)signo;
    stopping = 1;
}
static int runtime = -1, store = -1, dumps = -1;
static unsigned slot;
static uint64_t last_seq, last_started, wake_at, warn_at;
static bool attempted, gap;
static struct incident {
    struct ticket ticket;
    uint64_t real, arg, disabled, recovered, clear, start, helper_failed, stop_failed, ready;
    uint64_t wake, warning, asked;
    unsigned cpu, occurrences, fw_timestamp, terminated, curator, helper_argc;
    unsigned args[16];
    bool station, terminal, conflict, saved, invalid, recorded;
    char xcd[64], stamp[32];
    char name[24];
} c;

static bool write_all(int fd, const void *data, size_t len)
{
    const char *p = data;
    while (len) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        p += n;
        len -= (size_t)n;
    }
    return true;
}
static bool publish(int dir, const char *name, const void *data, size_t n, mode_t mode)
{
    if (dir < 0)
        return false;
    int fd = openat(dir, ".pending", O_WRONLY | O_NOFOLLOW | O_CREAT | O_EXCL | O_CLOEXEC, mode);
    if (fd < 0)
        return false;
    bool ok = write_all(fd, data, n) && (dir == runtime || fsync(fd) == 0);
    if (close(fd))
        ok = false;
    if (ok && !renameat(dir, ".pending", dir, name)) {
        if (dir != runtime)
            (void)fsync(dir);
        return true;
    }
    unlinkat(dir, ".pending", 0);
    return false;
}
static void evidence(void)
{
    char text[1536];
    int n = snprintf(
        text, sizeof text,
        "format=gr86-wlan-incident-v1\nkernel_seq=%" PRIu64 "\nwall_us=%" PRIu64
        "\npanic_us=%" PRIu64 "\nwlan_id=0x2f\narg7_us=%" PRIu64 "\nf1_us=%" PRIu64
        "\nfault_c4_us=%" PRIu64 "\nhelper_enoent_us=%" PRIu64 "\nclear_us=%" PRIu64
        "\nstop66_us=%" PRIu64 "\ndisabled_us=%" PRIu64 "\nevent3_us=%" PRIu64
        "\nnew_s8_us=%" PRIu64 "\nunifi_ready_us=%" PRIu64
        "\nprior_station=%u\nmanager_down=%u\nveto=%u\npermit_us=%" PRIu64 "\nphase=%" PRIu64
        "\nxcd=%s\ncpu=0x%x\noccurrences=%u\nfw_timestamp=0x%x\ntermination=%u\n"
        "curator_44=%u\nhelper_argc_plus_one=%u\narg_words_hex=%x %x %x %x %x %x %x %x %x %x %x %x "
        "%x %x %x %x\n",
        c.ticket.id, c.real, c.ticket.since, c.arg, c.wake, c.warning, c.helper_failed, c.clear,
        c.stop_failed, c.disabled, c.recovered, c.start, c.ready, c.station, c.terminal,
        c.conflict || c.invalid, c.asked, c.ticket.phase, c.saved ? "archived" : "unavailable",
        c.cpu, c.occurrences, c.fw_timestamp, c.terminated, c.curator, c.helper_argc, c.args[0],
        c.args[1], c.args[2], c.args[3], c.args[4], c.args[5], c.args[6], c.args[7], c.args[8],
        c.args[9], c.args[10], c.args[11], c.args[12], c.args[13], c.args[14], c.args[15]);
    if (n <= 0 || (size_t)n >= sizeof text || !publish(store, c.name, text, (size_t)n, 0600))
        fprintf(stderr, "wlan: cannot persist incident\n");
}
static void transition(unsigned state, uint64_t now)
{
    c.ticket.phase = state;
    if (state == REQUEST) {
        attempted = true;
        c.asked = now;
        c.ticket.deadline = now + 2 * SECOND; /* short-lived permission, never a retry */
    }
    if (!publish(runtime, "state", &c.ticket, sizeof c.ticket, 0644)) {
        unlinkat(runtime, "state", 0);
        c.invalid = true;
        c.ticket.phase = FAILED;
    }
    fprintf(stderr, "wlan: kernel_seq=%" PRIu64 " phase=%" PRIu64 "\n", c.ticket.id,
            c.ticket.phase);
    evidence();
}
static bool valid_name(const char *s)
{
    for (unsigned i = 0; i < 6; i++) {
        if (*s++ != '_')
            return false;
        unsigned count = 0;
        while (*s >= '0' && *s <= '9') {
            count++;
            s++;
        }
        if (i == 2 ? count != 4 : (!count || count > 2))
            return false;
    }
    return !strcmp(s, "_coredump.xcd") || !strcmp(s, "_coredump.xcd\n");
}
/* Preserve only the incident's named regular file. Never archive an old,
 * linked, empty, growing, oversized or failed helper result. */
static void archive_xcd(void)
{
    if (c.saved || !c.xcd[0] || !c.clear || c.helper_failed || dumps < 0 || store < 0)
        return;
    int src = openat(dumps, c.xcd, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (src < 0)
        return;
    struct stat st, end;
    int dst = -1;
    if (fdstat(src, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1 ||
        st.st_size <= 0 || st.st_size > MAX_XCD || st.st_mtime < (time_t)(c.real / SECOND) - 1 ||
        st.st_mtime > time(NULL) + 1)
        goto out;
    dst = openat(store, ".copy", O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY | O_CLOEXEC, 0600);
    if (dst < 0)
        goto out;
    char buf[16384];
    off_t left = st.st_size;
    while (left > 0) {
        ssize_t n = read(src, buf, left < (off_t)sizeof buf ? (size_t)left : sizeof buf);
        if (n <= 0 || !write_all(dst, buf, (size_t)n))
            goto out;
        left -= n;
    }
    if (fdstat(src, &end) || end.st_size != st.st_size || end.st_mtim.tv_sec != st.st_mtim.tv_sec ||
        end.st_mtim.tv_nsec != st.st_mtim.tv_nsec || fsync(dst))
        goto out;
    if (close(dst)) {
        dst = -1;
        unlinkat(store, ".copy", 0);
        goto out;
    }
    dst = -1;
    if (renameat(store, ".copy", store, c.stamp))
        unlinkat(store, ".copy", 0);
    else
        c.saved = true;
out:
    if (dst >= 0) {
        close(dst);
        unlinkat(store, ".copy", 0);
    }
    close(src);
}
static void kernel(char *line, uint64_t now, uint64_t wall)
{
    unsigned prio;
    uint64_t seq, t;
    char *p = strchr(line, ';');
    if (!p || sscanf(line, "%u,%" SCNu64 ",%" SCNu64 ",", &prio, &seq, &t) != 3) {
        gap = true;
        return;
    }
    if (last_seq && seq != last_seq + 1)
        gap = true;
    last_seq = seq;
    if (prio > 7 || !t)
        return; /* ignore userspace printk facility */
    ++p;
    if (strstr(p, "waking due to f1 interrupt"))
        wake_at = t;
    if (strstr(p, "SUBSYSTEM_TYPE_WLAN") && strstr(p, "CCP_EVENT_LEVEL_FAULT") &&
        strstr(p, "[ID = 0xc4]"))
        warn_at = t;
    if (!strncmp(p, "hydra: Host Event:", 18) && strstr(p, "SUBSYSTEM_TYPE_WLAN") &&
        strstr(p, "CCP_EVENT_LEVEL_PANIC") && strstr(p, "[ID = 0x2f]")) {
        if (c.ticket.phase == HOLD || c.ticket.phase == REQUEST) {
            transition(FAILED, now);
            attempted = true;
        }
        memset(&c, 0, sizeof c);
        c.ticket = (struct ticket){seq, t, t + 15 * SECOND, HOLD};
        c.real = wall;
        const char *cpu = strstr(p, "[CPU = ");
        if (cpu)
            (void)sscanf(cpu, "[CPU = %x]:[Occurrences = %x]:[Timestamp = %x]", &c.cpu,
                         &c.occurrences, &c.fw_timestamp);
        c.invalid =
            gap || !last_started || t <= last_started || t > now + SECOND || now > t + 2 * SECOND;
        last_started = 0;
        c.wake = wake_at;
        c.warning = warn_at;
        slot = (slot + 1) % SLOTS;
        snprintf(c.name, sizeof c.name, "incident-%u.txt", slot);
        snprintf(c.stamp, sizeof c.stamp, "incident-%u.xcd", slot);
        if (store >= 0)
            unlinkat(store, c.stamp, 0);
        evidence();
    }
    if (strstr(p, "S8: state --> HYDRA_SERVICE_STOP_REQUESTED"))
        last_started = 0;
    if (strstr(p, "S8: state --> HYDRA_SERVICE_STARTED")) {
        last_started = t;
        if (c.ticket.id && t > c.ticket.since)
            c.start = t;
    }
    if (c.ticket.phase != HOLD && c.ticket.phase != REQUEST)
        return;
    if (gap || t < c.ticket.since)
        c.invalid = true;
    if (seq == c.ticket.id + 1) {
        if (strncmp(p, "hydra: HOST_EVENT_REPORT_ARG = 0x7 ",
                    strlen("hydra: HOST_EVENT_REPORT_ARG = 0x7 "))) {
            c.invalid = true;
            c.ticket.phase = FAILED;
            evidence();
            return;
        }
        const char *arg = p + strlen("hydra: HOST_EVENT_REPORT_ARG = ");
        for (unsigned i = 0; i < 16; i++) {
            char *next;
            c.args[i] = (unsigned)strtoul(arg, &next, 16);
            if (next == arg)
                break;
            arg = next;
        }
        c.arg = t;
        transition(HOLD, now);
    }
    if (strstr(p, "handle_ccp_service_terminated_req, stag = 2, status = 193"))
        c.terminated = 193;
    if (strstr(p, "SUBSYSTEM_TYPE_CURATOR") && strstr(p, "[ID = 0x44]"))
        c.curator = 1;
    const char *argc = strstr(p, "wrong number of arguments (has ");
    unsigned actual;
    if (argc && sscanf(argc, "wrong number of arguments (has %u", &actual) == 1 && actual < 100)
        c.helper_argc = actual + 1;
    if (strstr(p, "event 3 occured for S8"))
        c.recovered = t;
    if (strstr(p, "WLAN service S8 is already disabled"))
        c.disabled = t;
    if (strstr(p, "Sending crash clear request, subsys_id = 4"))
        c.clear = t;
    if (strstr(p, "stag 0x0002, reason 66"))
        c.stop_failed = t;
    if (strstr(p, "call_usermodehelper_exec() failed with -2"))
        c.helper_failed = t;
    if (strstr(p, "unifi0: UniFi ready") && c.start && t >= c.start)
        c.ready = t;
    if (strstr(p, "S8: state --> HYDRA_SERVICE_START_REQUESTED") && !c.asked)
        c.conflict = true;
    const char *path = strstr(p, "/usr/sbin/coredump /var/log/");
    if (path) {
        path += strlen("/usr/sbin/coredump /var/log/");
        if (valid_name(path)) {
            size_t len = strcspn(path, "\n");
            memcpy(c.xcd, path, len);
            c.xcd[len] = 0;
        }
    }
}
struct reports {
    uint64_t on, other, alarm, exit, down, joined;
};
static uint32_t le32(const unsigned char *p)
{
    return p[0] | (unsigned)p[1] << 8 | (unsigned)p[2] << 16 | (unsigned)p[3] << 24;
}
static void manager(struct reports *r, const unsigned char *data, size_t len)
{
    for (size_t pos = 0; pos + 42 <= len; pos++) {
        const unsigned char *p = data + pos;
        if (memcmp(p, "DLT\1", 4) || p[16] != 61 || memcmp(p + 34, "TNM\0002NWM", 8))
            continue;
        size_t size = 16 + (p[18] << 8) + p[19];
        if (size < 42 || size > len - pos)
            continue;
        uint64_t wall = le32(p + 4) * SECOND + le32(p + 8);
        uint64_t tick = ((uint64_t)p[28] << 24 | p[29] << 16 | p[30] << 8 | p[31]) * 100;
        pos += size - 1;
        /* Reject rotated records from other boots and time jumps. */
        if (le32(p + 8) >= SECOND || wall < tick || c.real < c.ticket.since ||
            llabs((int64_t)(wall - tick) - (int64_t)(c.real - c.ticket.since)) > 2 * SECOND)
            continue;
#define HAS(s) memmem(p + 42, size - 42, s, sizeof(s) - 1)
        if (HAS("nb_nms_networkstatus_NotificationHandler") && HAS("NetworkName=Wi-Fi,Status=")) {
            if (wall < c.real) {
                if (HAS("Wi-Fi,Status=2,Alarm=0") && wall > r->on)
                    r->on = wall;
                else if (!HAS("Wi-Fi,Status=2,Alarm=0") && wall > r->other)
                    r->other = wall;
            } else if (HAS("Wi-Fi,Status=3,Alarm=1"))
                r->alarm = wall;
            else if (HAS("Wi-Fi,Status=0,Alarm=1"))
                r->down = wall;
            else if (HAS("Wi-Fi,Status=2,Alarm=0"))
                r->joined = wall;
            else if (!c.asked)
                c.conflict = true;
        }
        if (wall >= c.real && HAS("NpmRes_CbProcessTerminateRepMainWifi") &&
            HAS("MainWiFi Terminated"))
            r->exit = wall;
#undef HAS
    }
}
static void scan(int logs, struct reports *r)
{
    if (logs < 0)
        return;
    DIR *dir = fdopendir(openat(logs, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (!dir)
        return;
    struct dirent *e;
    static unsigned char buf[1024 * 1024];
    size_t budget = 8 * sizeof buf;
    while ((e = readdir(dir))) {
        if (strncmp(e->d_name, "DN_NWMNG.", 9))
            continue;
        int fd = openat(logs, e->d_name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
            continue;
        struct stat st;
        if (!fdstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 &&
            st.st_mtime >= (time_t)(c.real / SECOND - c.ticket.since / SECOND) - 3) {
            if ((size_t)st.st_size > budget) {
                close(fd);
                c.invalid = true;
                break;
            }
            budget -= (size_t)st.st_size;
            off_t off = st.st_size > (off_t)sizeof buf ? st.st_size - (off_t)sizeof buf : 0;
            ssize_t n = pread(fd, buf, sizeof buf, off);
            if (n > 0)
                manager(r, buf, (size_t)n);
        }
        close(fd);
    }
    closedir(dir);
}
static void decide(const struct reports *r, uint64_t now, bool carrier)
{
    if (c.ticket.phase != HOLD && c.ticket.phase != REQUEST)
        return;
    c.station = r->on > r->other;
    c.terminal =
        r->alarm && r->alarm <= r->exit && r->exit <= r->down && r->down <= c.real + 10 * SECOND;
    if (gap || stopping || c.invalid || now > c.ticket.since + 45 * SECOND) {
        transition(FAILED, now);
    } else if (c.start && c.ready && carrier && r->joined > c.real + c.start - c.ticket.since) {
        transition(RESTORED, now);
    } else if (!c.asked && now > c.ticket.deadline) {
        transition(FAILED, now);
    } else if (!attempted && !c.asked && !c.conflict && c.station && c.terminal && !r->joined &&
               !carrier && !c.start && c.arg && c.clear && c.disabled && c.recovered &&
               c.stop_failed && now >= c.ticket.since) {
        transition(REQUEST, now);
    }
}
static bool station_up(void)
{
    int fd = open("/sys/class/net/eth_wifi/carrier", O_RDONLY | O_CLOEXEC);
    char bit = 0;
    if (fd < 0)
        return false;
    ssize_t n = read(fd, &bit, 1);
    close(fd);
    return n == 1 && bit == '1';
}
static int secure_dir(const char *path, mode_t mode)
{
    if (mkdir(path, mode) && errno != EEXIST)
        return -1;
    int d = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    if (d < 0)
        return -1;
    if (fdstat(d, &st) || st.st_uid || (st.st_mode & 0777) != mode) {
        close(d);
        return -1;
    }
    return d;
}
static bool changed(int fd)
{
    char buf[8192] __attribute__((aligned(8)));
    bool relevant = false;
    ssize_t len;
    while ((len = read(fd, buf, sizeof buf)) > 0) {
        for (size_t i = 0; i < (size_t)len;) {
            const struct inotify_event *e = (const void *)(buf + i);
            if (e->mask & IN_Q_OVERFLOW)
                gap = true;
            if (e->len && (!strncmp(e->name, "DN_NWMNG.", 9) || valid_name(e->name)))
                relevant = true;
            i += sizeof *e + e->len;
        }
    }
    return relevant;
}
int main(void)
{
    umask(0022);
    signal(SIGTERM, stop);
    signal(SIGINT, stop);
    runtime = secure_dir(RUN, 0755);
    if (runtime < 0)
        return 1;
    unlinkat(runtime, "state", 0);
    unlinkat(runtime, ".pending", 0);
    store = secure_dir(STORE, 0700);
    if (store >= 0) {
        unlinkat(store, ".pending", 0);
        unlinkat(store, ".copy", 0);
        time_t oldest = time(NULL) + 1;
        for (unsigned i = 0; i < SLOTS; i++) {
            char name[32];
            struct stat st;
            snprintf(name, sizeof name, "incident-%u.txt", i);
            if (atstat(store, name, &st, AT_SYMLINK_NOFOLLOW)) {
                slot = (i + SLOTS - 1) % SLOTS;
                break;
            }
            if (st.st_mtime < oldest) {
                oldest = st.st_mtime;
                slot = (i + SLOTS - 1) % SLOTS;
            }
        }
    } else
        fprintf(stderr, "wlan: persistent storage unavailable\n");
    int k = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    int in = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (k < 0 || in < 0) {
        fprintf(stderr, "wlan: kernel event monitor unavailable\n");
        return 2;
    }
    int logs = -1;
    dumps = open(XCD, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    (void)inotify_add_watch(in, XCD, IN_CLOSE_WRITE | IN_MOVED_TO);
    uint64_t born = micros(CLOCK_MONOTONIC);
    struct pollfd fds[] = {{k, POLLIN, 0}, {in, POLLIN, 0}};
    struct reports r = {0};
    while (!stopping) {
        bool active = c.ticket.phase == HOLD || c.ticket.phase == REQUEST;
        uint64_t until = c.asked ? c.ticket.since + 45 * SECOND : c.ticket.deadline;
        uint64_t now = micros(CLOCK_MONOTONIC);
        int timeout = active ? (until > now ? (int)((until - now) / 1000 + 1) : 0) : -1;
        int rc = poll(fds, 2, timeout);
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc < 0 || (fds[0].revents & POLLHUP))
            return 3;
        bool update = changed(in) || !rc;
        char buf[65536];
        for (;;) {
            ssize_t n = read(k, buf, sizeof buf - 1);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0 && errno == EPIPE) {
                gap = true;
                continue;
            }
            if (n < 0 && errno == EAGAIN)
                break;
            if (n <= 0) {
                fprintf(stderr, "wlan: kernel event stream failed\n");
                return 4;
            }
            buf[n] = 0;
            uint64_t ts = 0;
            if (sscanf(buf, "%*u,%*u,%" SCNu64, &ts) != 1) {
                gap = true;
                continue;
            }
            if (ts < born) {
                if (strstr(buf, ";hydra: S8: state --> HYDRA_SERVICE_STARTED"))
                    last_started = ts;
                if (strstr(buf, ";hydra: S8: state --> HYDRA_SERVICE_STOP_REQUESTED"))
                    last_started = 0;
                continue;
            }
            now = micros(CLOCK_MONOTONIC);
            uint64_t prev = c.ticket.id;
            kernel(buf, now, micros(CLOCK_REALTIME) - (now >= ts ? now - ts : 0));
            if (prev != c.ticket.id) {
                memset(&r, 0, sizeof r);
                if (logs < 0 &&
                    inotify_add_watch(in, DLT, IN_MODIFY | IN_MOVED_TO | IN_CLOSE_WRITE) >= 0)
                    logs = open(DLT, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
                update = true;
            }
        }
        if (c.ticket.phase == HOLD || c.ticket.phase == REQUEST) {
            if (update)
                scan(logs, &r);
            bool copied = c.saved;
            if (c.clear && !c.saved)
                archive_xcd();
            if ((!c.recorded && c.recovered && c.disabled) || c.saved != copied) {
                c.recorded = true;
                evidence();
            }
            decide(&r, micros(CLOCK_MONOTONIC), station_up());
        }
    }
    if (c.ticket.phase == HOLD || c.ticket.phase == REQUEST)
        transition(FAILED, micros(CLOCK_MONOTONIC));
    unlinkat(runtime, "state", 0);
    return 0;
}
