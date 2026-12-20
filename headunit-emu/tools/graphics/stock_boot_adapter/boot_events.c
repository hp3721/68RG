/* Observe a disposable A14 QNX boot. Never forward guest log strings or
 * sample shared memory contents. Keep path failures distinct from ENOENT. */
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "sc_observe.h"
#include "canmid_observe.h"
#include "psm_labels.h"
#include "psm_board_observe.h"
#ifdef __QNXNTO__
#include <dirent.h>
#include <devctl.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/neutrino.h>
#include <sys/procfs.h>
#include <sys/procmgr.h>
#include <sys/syspage.h>
#if GR86_ENABLE_ROUTER_STATUS
#define GR86_ROUTER_STATUS_READER 1
#include "router_status.h"
#endif
#if GR86_ENABLE_BUS_WAIT
#define GR86_BUS_WAIT_READER 1
#include "bus_wait.h"
#endif
#endif

static long uptime(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    return (long)now.tv_sec;
}

#if GR86_ENABLE_ROUTER_STATUS && defined(__QNXNTO__)
/* Fixed numeric allocation fields only, from the emulator's own bounded
 * WFD diagnostic file. Never copy a raw line to serial. */
static void sample_wfd(void) {
    static long position;
    static unsigned emitted;
    char line[288];
    int owner, match, rotated, width, height, format, count;
    unsigned usage, result;
    FILE *stream;
    if (emitted >= 96) return;
    stream = fopen("/dev/shmem/platform/gr86_dual_wfd.log", "r");
    if (!stream) return;
    if (fseek(stream, position, SEEK_SET)) { fclose(stream); return; }
    for (unsigned n = 0; n < 256 && emitted < 96 && fgets(line, sizeof(line), stream); ++n) {
        long next = ftell(stream);
        if (next < 0 || !strchr(line, '\n')) break;
        position = next;
        if (sscanf(line, "GR86_DUAL_WFD create_images_enter owner=%d geometry_match=%d rotated=%d width=%d height=%d format=%d usage=0x%x count=%d",
                   &owner, &match, &rotated, &width, &height, &format, &usage, &count) == 8) {
            printf("GR86_WFD_REQUEST t=%ld owner=%d width=%d height=%d fmt=0x%x usage=0x%x count=%d\n",
                   uptime(), owner, width, height, (unsigned)format, usage, count);
            ++emitted;
        } else if (sscanf(line, "GR86_DUAL_WFD create_images_exit owner=%d result=0x%x",
                          &owner, &result) == 2) {
            printf("GR86_WFD_RESULT t=%ld owner=%d result=0x%x\n", uptime(), owner, result);
            ++emitted;
        }
    }
    fclose(stream);
}
#endif

/* Keep the power peer independent from potentially slow PPS, queue and
 * filesystem lookups. Only these paths contribute to the controller gate. */
static const char *const controller_paths[] = {
    "/dev/ser2", "/dev/uart0", "/dev/shmem/exfm_shm_001",
    "/dev/sem/exfm/sem_shmem_get", "/dev/sem/exfm/sem_shmem_op",
    "/tmp/PRCM_SYSTEM_REBOOT_CHECKED", "/dev/mqueue/prcm_mq"
};
static const char *const paths[] = {
    "/dev/shmem/platform/netsvc_started", "/dev/shmem/platform/meterready",
    "/dev/ser3", "/dev/ser4", "/dev/slm",
    "/dev/shmem/platform/firstMeterDrawing", "/dev/shmem/platform/mount_basefs_done",
    "/dev/shmem/platform/audio_initialized", "/dev/shmem/platform/ocpbridge_i2c_done",
    "/dev/i2c3", "/dev/i2c4", "/dev/i2c5", "/dev/i2c6",
    "/hvslogif", "/hvslogif/verbose",
    "/dev/smmuman", "/dev/spi2",
    "/dev/shmem/platform/exfm_started",
    "/pfs_sync_backup", "/pfs_backup", "/pdm",
    "/base/scripts/qnx_slm_complete.sh", "/dev/shmem/slm_complete",
    "/dev/shmem/slogger2", "/dev/shmem/gr86_pbm_eight",
    "/dev/shmem/gr86_pbm_overlap", "/dev/shmem/gr86_pbm_rearm_failed",
    "/pps/button/service", "/pps", "/pps/prcm", "/pps/prcm/server",
    "/pps/routercontroller/control", "/pps/routercontroller/state",
    "/pps/router/AREA_CENTER/state", "/pps/router/AREA_CENTER/transition",
    "/pps/router/AREA_TOUCH/state", "/pps/router/AREA_TOUCH/transition",
    "/dev/mqueue", "/dev/mqueue/slc_mq_req", "/dev/mqueue/slc_mq_info",
    "/dev/mqueue/slc_mq_ack", "/dev/mqueue/slc_mq_wake", "/tmp/SlaveInfo",
    "/dev/shmem/platform/can_started", "/dev/shmem/platform/tmd_started",
    "/data", "/log", "/tmp/dlt", "/dev/service_bus", "/dev/shmem/service_manager",
    "/dev/shmem/gr86_redraw_env", "/dev/shmem/gr86_noise_env",
    "/dev/can", "/dev/MeterCom", "/dev/uart11", "/pps/pdmd/server",
    "/tmp/STC__univ", "/dev/mqueue/du_mq_lib_to_du", "/dev/mqueue/du_mq_du_to_lib_01",
    "/dev/mqueue/STC_QUE_NAME", "/dev/mqueue/ioc_00000200", "/dev/mqueue/ioc_0000020s",
    "/dev/mqueue/ioc_00007200", "/dev/mqueue/ioc_0000720s",
    "/dev/mqueue/ioc_00007c00", "/dev/mqueue/ioc_00007c0s",
    "/log/dlt"
};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* A separate thread watches only the PID supplied by SLM and its child.
 * One blocked procfs operation cannot hold up path or slog observations. */
#ifdef __QNXNTO__
static void limit_ipc(void) {
    struct sigevent ev;
    _Uint64t ns = 250000000;
    SIGEV_UNBLOCK_INIT(&ev);
    TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, &ev, &ns, NULL);
}
/* Limit labels to known processes. Do not read argv, environment or memory. */
static const char *program(int fd) {
    static const char *const names[] = {
        "procnto-smp-instr", "procnto-smp", "devc-serpci", "devc-metermid",
        "devc-uartmid", "devb-sdmmc", "io-pkt-v6-hc", "io-audio", "pps", "mqueue", "pipe",
        "tmm", "system_setting", "RoutingAdapterAMP", "LocSNS", "acn",
        "MIDDraw", "MeterCore", "gpu_drv", "screen", "cam", "windowrouter",
        "bus_proxy", "service_bus", "service_manager", "slogger2", "slog2info", "wdp", "stc", "exfm", "PBM",
        "PRCM", "psm", "pidin", "sh", "ksh", "sleep", "touch", "grep", "slm",
        "LPDM", "brconfig", "inetd", "ntpd", "cpuUsageChk", "boot-events", "dlt-daemon", "xm_uartbridge",
        "spidev", "CANMID_UART", "PDMD", "sinf", "ButtonDispatcher", "mTouch",
        "top", "hogs", "io-usb-otg", "gpuhighpri1", "gpuhighpri2", "gpuhighpri3", "gpuhighpri5",
        "graphic-lockup-monitor", "screen-noise-checker", "vsi", "ServiceManager", "ServiceBus",
        "SlaveController", "WindowRouter", "WindowProxy", "OpeningAnimation_CID",
        "dlt-receive", "slog2_dlt-adaptor-stdin",
        "MeterService", "devc-ser8250", "devc-pty", "pci-server", "random", "hdcpm"
    };
    unsigned i;
    const char *name;
    struct { procfs_debuginfo info; char rest[512]; } dbg;
    memset(&dbg, 0, sizeof(dbg));
    limit_ipc();
    if (devctl(fd, DCMD_PROC_MAPDEBUG_BASE, &dbg, sizeof(dbg), NULL))
        return "unreadable";
    dbg.rest[sizeof(dbg.rest) - 1] = 0;
    name = strrchr(dbg.info.path, '/');
    name = name ? name + 1 : dbg.info.path;
    for (i = 0; i < COUNT(names); ++i)
        if (!strcmp(names[i], name)) return names[i];
    return "other";
}
/* For listed board processes, report only a fixed variant label.
 * Keep the previous GPU prefix check separate from full-command matching. */
static void board_role(pid_t pid, const char *image) {
    static const char *const roles[] = {
        "gpu_drv", "gpuhighpri1 -c /dev/shmem/loaderfat/vmware/graphics-dual.conf",
#if GR86_NATIVE_NAMES
        "gpuhighpri3"
#else
        "/usr/local/base/usr/bin/gpuhighpri3"
#endif
    };
    char path[64], prefix[GR86_PSM_BOARD_BYTES];
    const char *label = gr86_psm_board_label(image);
    int role = -1, fd, rc;
    ssize_t n, j;
    size_t need;
    if (!strcmp(image, "gpu_drv")) role = 0;
    else if (!strcmp(image, "screen") || !strcmp(image, "gpuhighpri1")) role = 1;
    else if (!strcmp(image, "MIDDraw") || !strcmp(image, "gpuhighpri3")) role = 2;
    if (!label && role < 0) return;
    need = role >= 0 ? strlen(roles[role]) : 0;
    if (need > sizeof(prefix)) return;
    snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)pid);
    limit_ipc();
    fd = open(path, O_RDONLY);
    if (fd < 0) {
        rc = errno;
        if (role >= 0) printf("GR86_TRACE_GPU t=%ld role=%d unknown=%d\n", uptime(), role, rc);
        if (label) printf("GR86_TRACE_BOARD t=%ld role=%s variant=incomplete errno=%d\n",
                          uptime(), label, rc);
        return;
    }
    limit_ipc();
    n = read(fd, prefix, sizeof(prefix));
    rc = n < 0 ? errno : 0;
    limit_ipc();
    close(fd);
    if (label) printf("GR86_TRACE_BOARD t=%ld role=%s variant=%s errno=%d\n",
                      uptime(), label,
                      gr86_psm_board_variant(image, prefix, n > 0 ? (size_t)n : 0), rc);
    if (role < 0) return;
    for (j = 0; j < n; ++j) if (!prefix[j]) prefix[j] = ' ';
    if (n < (ssize_t)need)
        printf("GR86_TRACE_GPU t=%ld role=%d unknown=%d short=%d\n",
               uptime(), role, rc, n >= 0);
    else
        printf("GR86_TRACE_GPU t=%ld role=%d match=%d\n", uptime(), role,
               !memcmp(prefix, roles[role], need));
}
struct cpu_row {
    pid_t pid;
    pid_t parent;
    const char *label;
    unsigned epoch;
    unsigned shell_children;
    unsigned long long total;
    unsigned long long children;
    unsigned long long reaped;
    unsigned long long sample;
    unsigned priority;
    int net_shell;
};
static struct cpu_row rows[1024];
/* Attribute live shells to their nearest visible non-shell ancestor.
 * PID relationships only. Command lines and memory never enter the log. */
static int is_shell(const struct cpu_row *row) {
    return !strcmp(row->label, "sh") || !strcmp(row->label, "ksh");
}
static void shell_sources(unsigned n, unsigned epoch) {
    unsigned i, j, step, missed = 0;
    for (i = 0; i < n; ++i) {
        pid_t ancestor;
        if (rows[i].epoch != epoch || !is_shell(&rows[i])) continue;
        ancestor = rows[i].parent;
        for (step = 0; step < 16; ++step) {
            for (j = 0; j < n; ++j)
                if (rows[j].pid == ancestor && rows[j].epoch == epoch) break;
            if (j == n) break;
            if (!is_shell(&rows[j])) {
                ++rows[j].shell_children;
                break;
            }
            ancestor = rows[j].parent;
        }
        if (step == 16 || j == n) ++missed;
    }
    for (i = 0; i < n; ++i) {
        if (rows[i].shell_children >= 2)
            printf("GR86_TRACE_SHELLS t=%ld parent=%s index=%u count=%u\n",
                   uptime(), rows[i].label, i, rows[i].shell_children);
        rows[i].shell_children = 0;
    }
    if (missed) printf("GR86_TRACE_SHELLS t=%ld unknown=%u\n", uptime(), missed);
}
/* Match A14 top and hogs. The first num_cpu threads of PID 1 own the
 * per-CPU idle clocks. Do not interpret the whole procnto total as load. */
static void sample_idle(void) {
    int n = _syspage_ptr->num_cpu;
    struct timespec now;
    if (n < 1 || n > 16) return;
    for (int i = 0; i < n; ++i) {
        clockid_t id = ClockId(1, i + 1);
        if (id == (clockid_t)-1 || clock_gettime(id, &now)) {
            printf("GR86_TRACE_IDLE t=%ld cpu=%d unknown=%d\n", uptime(), i, errno);
        } else {
            printf("GR86_TRACE_IDLE t=%ld cpu=%d idle_ms=%llu\n", uptime(), i,
                   (unsigned long long)now.tv_sec * 1000 + now.tv_nsec / 1000000);
        }
    }
}
static void report_mask(pid_t pid, const char *name) {
    procfs_threadctl query;
    uint32_t data[3] = {1, 0, 0};
    char path[64];
    int fd, rc;
    if (_syspage_ptr->num_cpu > 32 || !_syspage_ptr->num_cpu) return;
    snprintf(path, sizeof(path), "/proc/%d/as", (int)pid);
    limit_ipc();
    fd = open(path, O_RDONLY);
    if (fd < 0) rc = errno;
    else {
        /* Same read as stock pidin -fi: one mask word, both input
         * masks zero to query only. Never retry on a writable descriptor. */
        memset(&query, 0, sizeof(query));
        query.tid = 1;
        query.cmd = _NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT;
        memcpy(query.data, data, sizeof(data));
        limit_ipc();
        rc = devctl(fd, DCMD_PROC_THREADCTL, &query,
                    offsetof(procfs_threadctl, data) + sizeof(data), NULL);
        limit_ipc();
        close(fd);
        if (!rc) memcpy(data, query.data, sizeof(data));
    }
    if (!rc && data[1])
        printf("GR86_TRACE_MASK t=%ld name=%s run=%x inherit=%x\n", uptime(), name,
               (unsigned)data[1], (unsigned)data[2]);
    else
        printf("GR86_TRACE_MASK t=%ld name=%s unknown=%d\n", uptime(), name, rc);
}
static const char *peer_label(const procfs_status *s);
/* The QNX mask syscall is also a query when both masks are zero.
 * Observe via the already opened read-only process handle, as pidin does. */
static void pipe_masks(int fd, const procfs_info *p) {
    unsigned observed = 0, pair = 0, all = 0, ready = 0, failed = 0;
    for (int tid = 1; observed < 48 && observed < (unsigned)p->num_threads; ) {
        procfs_threadctl query;
        procfs_status task;
        uint32_t data[3] = {1, 0, 0};
        memset(&task, 0, sizeof(task));
        task.tid = tid;
        limit_ipc();
        if (devctl(fd, DCMD_PROC_TIDSTATUS, &task, sizeof(task), NULL) ||
            task.pid != p->pid || task.tid < tid || task.tid > 65535) {
            ++failed;
            break;
        }
        tid = task.tid + 1;
        if (task.state == STATE_READY) ++ready;
        memset(&query, 0, sizeof(query));
        query.tid = task.tid;
        query.cmd = _NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT;
        memcpy(query.data, data, sizeof(data));
        limit_ipc();
        if (devctl(fd, DCMD_PROC_THREADCTL, &query,
                   offsetof(procfs_threadctl, data) + sizeof(data), NULL)) ++failed;
        else {
            memcpy(data, query.data, sizeof(data));
            if (data[1] == 3 && data[2] == 3) ++pair;
            if (data[1] == 15 && data[2] == 15) ++all;
        }
        ++observed;
    }
    printf("GR86_PIPE_CPUS t=%ld measured=%u total=%u pair=%u all=%u runnable=%u errors=%u\n",
           uptime(), observed, (unsigned)p->num_threads, pair, all, ready, failed);
}
/* Use the same verified, read-only process descriptor as the CPU sampler.
 * Record scheduler / blocked-peer classifications only, no memory, stack,
 * registers, thread names, payloads, or socket identifiers. */
static void sample_bus(int fd, const procfs_info *p, unsigned pass) {
    unsigned count = 0;
    int rc = 0;
    for (int tid = 1; count < 48 && count < (unsigned)p->num_threads; ) {
        procfs_status task;
        memset(&task, 0, sizeof(task));
        task.tid = tid;
        limit_ipc();
        rc = devctl(fd, DCMD_PROC_TIDSTATUS, &task, sizeof(task), NULL);
        if (rc || task.pid != p->pid || task.tid < tid || task.tid > 65535) {
            if (!rc) rc = ESRCH;
            break;
        }
        printf("GR86_BUS_THREAD t=%ld pass=%u thread=%u state=%u ready=%d pri=%u cpu=%u runtime_us=%llu peer=%s blocked_ms=%llu\n",
               uptime(), pass, (unsigned)task.tid, (unsigned)task.state,
               task.state == STATE_READY, (unsigned)task.priority, (unsigned)task.last_cpu,
               (unsigned long long)task.sutime / 1000, peer_label(&task),
               (unsigned long long)task.nsec_since_block / 1000000);
        tid = task.tid + 1;
        ++count;
    }
    printf("GR86_BUS_THREADS t=%ld pass=%u measured=%u total=%u errno=%d\n",
           uptime(), pass, count, (unsigned)p->num_threads, rc);
}
/* Stock network-setup.sh lines 13, 16-18. These are image basenames, not
 * proof of a specific script invocation. Use the CPU pass's open descriptor
 * and resolve direct parents only from rows seen during that same pass. */
static const char *const net_names[] = {"brconfig", "inetd", "ntpd", "touch"};
struct net_sample {
    unsigned hits;
    pid_t parent;
    int state;
};
static unsigned net_index(const char *image) {
    unsigned i;
    for (i = 0; i < COUNT(net_names); ++i)
        if (!strcmp(image, net_names[i])) break;
    return i;
}
static void sample_net(struct net_sample *net, int fd, const procfs_info *p,
                       const char *image) {
    unsigned i = net_index(image);
    procfs_status task;
    if (i == COUNT(net_names) || ++net[i].hits != 1) return;
    net[i].parent = p->parent;
    net[i].state = -1;
    memset(&task, 0, sizeof(task));
    task.tid = 1;
    limit_ipc();
    if (!devctl(fd, DCMD_PROC_TIDSTATUS, &task, sizeof(task), NULL) &&
        task.pid == p->pid && task.tid == 1)
        net[i].state = (int)task.state;
}
static void report_net(const struct net_sample *net, unsigned n, unsigned epoch, int complete) {
    static struct { int present, shell, state; } prior[COUNT(net_names)];
    for (unsigned i = 0; i < COUNT(net_names); ++i) {
        /* -1 means unmeasured. Multiple matches establish presence only.
         * A clean miss says nothing about commands between samples. */
        int present = net[i].hits ? 1 : (complete ? 0 : -1);
        int shell = -1, state = -1;
        if (net[i].hits == 1) {
            state = net[i].state;
            for (unsigned j = 0; j < n; ++j) {
                if (rows[j].epoch != epoch || rows[j].pid != net[i].parent) continue;
                shell = rows[j].net_shell;
                break;
            }
        }
        if (epoch > 1 && prior[i].present == present &&
            prior[i].shell == shell && prior[i].state == state) continue;
        printf("GR86_TRACE_NET t=%ld name=%s present=%d shell=%d state=%d\n",
               uptime(), net_names[i], present, shell, state);
        prior[i].present = present;
        prior[i].shell = shell;
        prior[i].state = state;
    }
}
static void *sample_cpu(void *unused) {
    unsigned pass, n = 0, i, j;
    int observe_bus = !access("/dev/shmem/loaderfat/adapter/observe-bus", F_OK);
    (void)unused;
    for (pass = 0; pass < 9; ++pass) {
        DIR *dir;
        struct dirent *e;
        unsigned errors = 0, live = 0, overflow = 0, shells = 0;
        struct net_sample net[COUNT(net_names)] = {{0}};
        int net_complete = 1;
        unsigned long long now;
        if (pass) sleep(5); /* Measurement only, never in the boot path. */
        printf("GR86_TRACE_LOAD_BEGIN t=%ld pass=%u\n", uptime(), pass);
        sample_idle();
        dir = opendir("/proc");
        if (!dir) {
            report_net(net, n, pass + 1, 0);
            return NULL;
        }
        for (;;) {
            int fd, rc;
            char path[64], *end;
            procfs_info p;
            errno = 0;
            e = readdir(dir);
            if (!e) {
                if (errno) net_complete = 0;
                break;
            }
            long pid = strtol(e->d_name, &end, 10);
            if (pid < 1 || *end) continue;
            for (i = 0; i < n && rows[i].pid != pid; ++i) {}
            /* Never starve previously observed PIDs if the table fills. */
            if (i == COUNT(rows)) { ++overflow; continue; }
            snprintf(path, sizeof(path), "/proc/%ld/as", pid);
            limit_ipc();
            fd = open(path, O_RDONLY);
            if (fd < 0) { ++errors; continue; }
            limit_ipc();
            rc = devctl(fd, DCMD_PROC_INFO, &p, sizeof(p), NULL);
            if (!rc && p.pid == pid) {
                unsigned long long children = p.cutime + p.cstime;
                const char *net_image;
                ++live;
                now = p.utime + p.stime;
                if (i == n) {
                    rows[n].label = program(fd);
                    rows[n++].pid = p.pid;
                    net_image = rows[i].label;
                    board_role(p.pid, rows[i].label);
                    if (!strcmp(rows[i].label, "OpeningAnimation_CID") ||
                        !strcmp(rows[i].label, "acn") || !strcmp(rows[i].label, "windowrouter") ||
                        !strcmp(rows[i].label, "dlt-daemon") || !strcmp(rows[i].label, "dlt-receive") ||
                        !strcmp(rows[i].label, "tmm") || !strcmp(rows[i].label, "system_setting") ||
                        !strcmp(rows[i].label, "sinf") || !strcmp(rows[i].label, "psm") ||
                        !strcmp(rows[i].label, "RoutingAdapterAMP") || !strcmp(rows[i].label, "LocSNS") ||
                        !strcmp(rows[i].label, "stc") || !strcmp(rows[i].label, "vsi") ||
                        !strcmp(rows[i].label, "CANMID_UART") || !strcmp(rows[i].label, "PDMD") ||
                        !strcmp(rows[i].label, "ServiceManager") || !strcmp(rows[i].label, "ServiceBus") ||
                        !strcmp(rows[i].label, "graphic-lockup-monitor") ||
                        !strcmp(rows[i].label, "screen-noise-checker") ||
                        !strcmp(rows[i].label, "WindowProxy"))
                        printf("GR86_TRACE_ROUTE t=%ld name=%s\n", uptime(), rows[i].label);
                } else {
                    /* A shell can exec in place. Recheck only candidates on
                     * the existing descriptor, including failed image reads. */
                    net_image = rows[i].label;
                    if (is_shell(&rows[i]) || !strcmp(net_image, "unreadable") ||
                        net_index(net_image) < COUNT(net_names))
                        net_image = program(fd);
                    if (now >= rows[i].total) rows[i].sample = now - rows[i].total;
                    if (children >= rows[i].children)
                        rows[i].reaped = children - rows[i].children;
                }
                if (!strcmp(net_image, "unreadable")) {
                    net_complete = 0;
                    rows[i].net_shell = -1;
                } else {
                    rows[i].net_shell = !strcmp(net_image, "sh") || !strcmp(net_image, "ksh");
                    sample_net(net, fd, &p, net_image);
                }
                if (is_shell(&rows[i])) ++shells;
                if (observe_bus && !strcmp(rows[i].label, "pipe") &&
                    (pass == 1 || pass == 4 || pass == 7)) pipe_masks(fd, &p);
                if (observe_bus && !strcmp(rows[i].label, "bus_proxy")) {
                    if (pass == 2) report_mask(p.pid, "bus_proxy");
                    sample_bus(fd, &p, pass);
                }
                rows[i].parent = p.parent;
                rows[i].epoch = pass + 1;
                rows[i].children = children;
                rows[i].total = now;
                rows[i].priority = p.priority;
            } else ++errors;
            limit_ipc();
            close(fd);
        }
        closedir(dir);
        report_net(net, n, pass + 1, net_complete && live && !errors && !overflow);
        shell_sources(n, pass + 1);
        for (j = 0; pass && j < 10; ++j) {
            unsigned top = 0;
            for (i = 1; i < n; ++i)
                if (rows[i].sample > rows[top].sample) top = i;
            if (rows[top].sample == 0) break;
            printf("GR86_TRACE_LOAD t=%ld index=%u name=%s pri=%u cpu_ms=%llu\n",
                   uptime(), top, rows[top].label, rows[top].priority, rows[top].sample / 1000000);
            rows[top].sample = 0;
        }
        /* Reaped children are a separate series, never added to live CPU
         * measurements. A process can occur in both at different times. */
        for (j = 0; pass && j < 3; ++j) {
            unsigned top = 0;
            for (i = 1; i < n; ++i)
                if (rows[i].reaped > rows[top].reaped) top = i;
            if (rows[top].reaped == 0) break;
            printf("GR86_TRACE_REAP t=%ld index=%u parent=%s cpu_ms=%llu\n",
                   uptime(), top, rows[top].label, rows[top].reaped / 1000000);
            rows[top].reaped = 0;
        }
        for (i = 0; i < n; ++i) rows[i].sample = rows[i].reaped = 0;
        printf("GR86_TRACE_LIVE t=%ld seen=%u shells=%u overflow=%u\n", uptime(), live, shells, overflow);
        printf("GR86_TRACE_LOAD_END t=%ld pass=%u n=%u errors=%u\n", uptime(), pass, n, errors);
    }
    return NULL;
}
static int status_of(pid_t pid, procfs_info *meta, procfs_status *s, const char **label) {
    char path[64];
    int fd, rc;
    memset(meta, 0, sizeof(*meta));
    memset(s, 0, sizeof(*s));
    snprintf(path, sizeof(path), "/proc/%d/as", (int)pid);
    limit_ipc();
    fd = open(path, O_RDONLY);
    if (fd < 0) return errno;
    limit_ipc();
    rc = devctl(fd, DCMD_PROC_INFO, meta, sizeof(*meta), NULL);
    if (!rc) {
        s->tid = 1;
        limit_ipc();
        rc = devctl(fd, DCMD_PROC_TIDSTATUS, s, sizeof(*s), NULL);
        if (!rc && (s->pid != pid || s->tid != 1)) rc = ESRCH;
    }
    if (!rc && label) *label = program(fd);
    limit_ipc();
    close(fd);
    return rc;
}
struct watch {
    const char *name;
    pid_t pid;
};
static struct watch targets[] = {{"slm_complete", 0}, {"PBM", 0}, {"PRCM", 0},
                                 {"SlaveController", 0}, {"WindowRouter", 0},
                                 {"stc", 0}, {"CANMID_UART", 0}};
static const char *peer_label(const procfs_status *s) {
    int fd;
    char path[64];
    const char *label;
    if (s->state != STATE_SEND && s->state != STATE_REPLY) return "none";
    if (s->blocked.connect.pid <= 0) return "unknown";
    snprintf(path, sizeof(path), "/proc/%d/as", (int)s->blocked.connect.pid);
    limit_ipc();
    fd = open(path, O_RDONLY);
    if (fd < 0) return "unreadable";
    label = program(fd);
    limit_ipc();
    close(fd);
    return label;
}

/* QNX EXFM's main joins its UART reader. The reader waits for the driver's
 * reply when there is no event queued. Do not treat the mere presence of a
 * character device, an unrelated thread, or a procfs timeout as readiness. */
static pid_t locate_exfm(void) {
    DIR *dir = opendir("/proc");
    struct dirent *e;
    pid_t match = -1;
    if (!dir) return -1;
    while ((e = readdir(dir)) != NULL) {
        char *end;
        char path[64];
        long id = strtol(e->d_name, &end, 10);
        int fd;
        if (*end || id < 2) continue;
        snprintf(path, sizeof(path), "/proc/%ld/as", id);
        limit_ipc();
        fd = open(path, O_RDONLY);
        if (fd == -1) continue;
        if (!strcmp(program(fd), "exfm")) match = (pid_t)id;
        limit_ipc();
        close(fd);
        if (match > 0) break;
    }
    closedir(dir);
    return match;
}
/* A read-only snapshot of the UARTMID-to-serial leg. No policy depends on
 * a transient driver thread being blocked at the instant of sampling. */
static int serial_peer(pid_t pid) {
    char path[64];
    int fd, result = -1;
    procfs_status task;
    snprintf(path, sizeof(path), "/proc/%d/as", (int)pid);
    limit_ipc();
    fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    for (int tid = 1; tid <= 48; ) {
        int rc;
        memset(&task, 0, sizeof(task));
        task.tid = tid;
        limit_ipc();
        rc = devctl(fd, DCMD_PROC_TIDSTATUS, &task, sizeof(task), NULL);
        if (rc == ESRCH || rc == ENOENT) { result = 0; break; }
        if (rc || task.pid != pid || task.tid < tid) break;
        if (task.state == STATE_REPLY && !strcmp(peer_label(&task), "devc-serpci")) {
            result = 1;
            break;
        }
        tid = task.tid + 1;
    }
    limit_ipc();
    close(fd);
    return result;
}
static int receiver_waiting(void) {
    static pid_t pid = -1;
    static int last = -2, last_main = -2;
    procfs_info p;
    procfs_status primary_thread, worker;
    const char *label = "unknown", *peer = "unknown";
    char path[64];
    int fd, rc = ESRCH, state = -1, primary = -1;
    if (pid < 0) pid = locate_exfm();
    if (pid >= 0) {
        rc = status_of(pid, &p, &primary_thread, &label);
        if (!rc && !strcmp(label, "exfm")) primary = primary_thread.state;
        else pid = -1;
    }
    if (primary == STATE_JOIN && primary_thread.blocked.join.tid > 1) {
        snprintf(path, sizeof(path), "/proc/%d/as", (int)pid);
        limit_ipc();
        fd = open(path, O_RDONLY);
        if (fd < 0) rc = errno;
        else {
            memset(&worker, 0, sizeof(worker));
            worker.tid = primary_thread.blocked.join.tid;
            limit_ipc();
            rc = devctl(fd, DCMD_PROC_TIDSTATUS, &worker, sizeof(worker), NULL);
            if (!rc && worker.pid == pid && worker.tid == primary_thread.blocked.join.tid) {
                state = worker.state;
                peer = peer_label(&worker);
            }
            limit_ipc();
            close(fd);
        }
    }
    if (last != state || last_main != primary) {
        printf("GR86_TRACE_RX t=%ld main=%d worker=%d peer=%s rc=%d\n",
               uptime(), primary, state, peer, rc);
        if (primary == STATE_STOPPED || state == STATE_STOPPED) {
            const procfs_status *stopped = primary == STATE_STOPPED ? &primary_thread : &worker;
            printf("GR86_TRACE_RX_STOP t=%ld main=%d why=%u what=%u syscall=%d\n",
                   uptime(), primary == STATE_STOPPED, (unsigned)stopped->why,
                   (unsigned)stopped->what, (int)stopped->syscall);
        }
        last = state;
        last_main = primary;
    }
    if (primary == STATE_JOIN && state == STATE_REPLY && !strcmp(peer, "devc-uartmid")) {
        printf("GR86_TRACE_DRIVER_RX t=%ld serial_reply=%d\n",
               uptime(), serial_peer(worker.blocked.connect.pid));
        return 1;
    }
    return 0;
}
static void *watch_target(void *arg) {
    struct watch *w = arg;
    unsigned i;
    int prev_state = -1, prev_child = -1;
    unsigned long long birth = 0, prev_time = 0;
    int track_image = !strcmp(w->name, "SlaveController") || !strcmp(w->name, "WindowRouter") ||
                      !strcmp(w->name, "stc") || !strcmp(w->name, "CANMID_UART");
    const char *image = "unknown", *last_image = "unknown";
    for (i = 0; i < 150; ++i) {
        procfs_info p, c;
        procfs_status s, cs;
        const char *childname = "none";
        int rc = status_of(w->pid, &p, &s, track_image ? &image : NULL);
        int child = -1;
        if (rc) {
            printf("GR86_TRACE_PROC t=%ld name=%s rc=%d\n", uptime(), w->name, rc);
            break;
        }
        if (p.child > 0 && !strcmp(w->name, "slm_complete")) {
            int cr = status_of(p.child, &c, &cs, &childname);
            child = cr ? -cr - 1 : (int)cs.state;
        }
        if (s.state != prev_state || child != prev_child || i % 10 == 0 ||
            (track_image && (strcmp(last_image, image) || birth != p.start_time || prev_time > s.sutime))) {
            if (i == 0 || i == 10) report_mask(w->pid, w->name);
            if (child >= 0 && child != prev_child) report_mask(p.child, childname);
            printf("GR86_TRACE_PROC t=%ld name=%s state=%d child=%d threads=%u\n",
                   uptime(), w->name, (int)s.state, child, (unsigned)p.num_threads);
            if (child >= 0)
                printf("GR86_TRACE_CHILD t=%ld name=%s pri=%u cpu=%u runtime_us=%llu\n",
                       uptime(), childname, (unsigned)cs.priority, (unsigned)cs.last_cpu,
                       (unsigned long long)cs.sutime / 1000);
            if (track_image) {
                printf("GR86_TRACE_IMAGE t=%ld name=%s image=%s same_birth=%d counter_back=%d\n",
                       uptime(), w->name, image, birth && birth == p.start_time, prev_time > s.sutime);
                printf("GR86_TRACE_THREAD t=%ld name=%s state=%u pri=%u cpu=%u runtime_us=%llu peer=%s blocked_ms=%llu\n",
                       uptime(), w->name, (unsigned)s.state, (unsigned)s.priority, (unsigned)s.last_cpu,
                       (unsigned long long)s.sutime / 1000, peer_label(&s),
                       (unsigned long long)s.nsec_since_block / 1000000);
            }
            prev_state = s.state;
            prev_child = child;
        }
        birth = p.start_time;
        last_image = image;
        prev_time = s.sutime;
        sleep(1);
    }
    return NULL;
}
static void on_start(const char *name, const char *line) {
    unsigned i;
    int pid;
    const char *token = strstr(line, " - pid ");
    if (!token || sscanf(token, " - pid %d", &pid) != 1 || pid < 2) return;
    for (i = 0; i < COUNT(targets); ++i) {
        if (!strcmp(targets[i].name, name) && targets[i].pid == 0) {
            pthread_t thread;
            int rc;
            targets[i].pid = pid;
            rc = pthread_create(&thread, NULL, watch_target, &targets[i]);
            if (!rc) pthread_detach(thread);
            printf("GR86_TRACE_WATCH t=%ld name=%s rc=%d\n", uptime(), targets[i].name, rc);
            if (!strcmp(name, "PRCM") &&
                !pthread_create(&thread, NULL, sample_cpu, NULL)) pthread_detach(thread);
        }
    }
}
#endif

static void read_sc_events(void) {
    static int fd = -1;
    static const char *const labels[SC_END] = {
        "init", "registered_local", "accept_enter", "accept",
        "mq_post_4", "mq_post_18", "mq_post_other", "mq_timed_enter",
        "mq_read_4", "mq_read_18", "mq_read_other", "boot_factor", "defaults",
        "send_9", "send_other", "defaults_enter"
    };
    struct sc_event event;
    unsigned i;
    if (fd < 0) fd = open(SC_EVENTS_FILE, O_RDONLY);
    if (fd < 0) return;
    for (i = 0; i < 64; ++i) {
        if (read(fd, &event, sizeof(event)) != sizeof(event)) break;
        if (event.ms && event.type >= 0 && event.type < SC_END)
            printf("GR86_TRACE_SC ms=%u event=%s result=%d errno=%d\n",
                   (unsigned)event.ms, labels[event.type], (int)event.result, (int)event.error);
    }
}

/* Read only the current router state. Never open PPS control or print
 * arbitrary values. A numeric token mask identifies candidates, not proof
 * of a committed transition. Unknown / partial reads stay distinguishable. */
#ifdef __QNXNTO__
static void observe_router(void) {
    const char *path = "/pps/routercontroller/state";
    static int prior = -1, prev_error = -1, prev_other = -1;
    static unsigned prev_mask, reports;
    char buffer[4097];
    ssize_t n;
    int fd, err, status = 0, other = 0;
    unsigned mask = 0;
    if (reports >= 128) return;
    limit_ipc();
    fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        err = errno;
    } else {
        limit_ipc();
        n = read(fd, buffer, sizeof(buffer) - 1);
        err = n < 0 ? errno : 0;
        limit_ipc();
        close(fd);
        if (n > 0 && (size_t)n < sizeof(buffer) - 1) {
            char *p;
            status = 1;
            buffer[n] = 0;
            p = strstr(buffer, "currentModes:");
            if (p) {
                status = 2;
                p += sizeof("currentModes:") - 1;
                while (*p && *p != '\n') {
                    if (*p >= '0' && *p <= '9') {
                        char *next = p + 1;
                        while (*next >= '0' && *next <= '9') ++next;
                        if (next == p + 1) mask |= 1u << (*p - '0');
                        else other = 1;
                        p = next;
                    } else ++p;
                }
            }
        } else if (n == (ssize_t)sizeof(buffer) - 1) err = EOVERFLOW;
    }
    if (prior != status || prev_error != err || mask != prev_mask || other != prev_other) {
        printf("GR86_TRACE_ROUTER t=%ld state=%s errno=%d tokens=%u other=%d\n",
               uptime(), status == 2 ? "currentModes" : status == 1 ? "no_key" : "unknown",
               err, mask, other);
        prior = status;
        prev_error = err;
        prev_mask = mask;
        prev_other = other;
        ++reports;
    }
}
#endif
static void read_stc_events(void) {
    static int fd = -1;
    static const char *const labels[STC_END] = {
        "bindings", "pdm", "vehicle_init", "set_indata", "facade_start",
        "can_init", "meter_init", "loop_enter", "loop_exit",
        "can_open_w", "can_open_r", "can_mask", "can_timeout", "can_setup", "can_start",
        "board_scope", "board_empty", "board_create", "board_readback"
    };
    struct sc_event event;
    unsigned i;
    if (fd < 0) fd = open(STC_EVENTS_FILE, O_RDONLY);
    if (fd < 0) return;
    for (i = 0; i < 64; ++i) {
        if (read(fd, &event, sizeof(event)) != sizeof(event)) break;
        if (event.ms && event.type >= 0 && event.type < STC_END &&
            event.result >= -1 && event.result <= 1)
            printf("GR86_TRACE_STC ms=%u event=%s sign=%d error=%d\n",
                   (unsigned)event.ms, labels[event.type], (int)event.result, (int)event.error);
    }
}
#ifdef __QNXNTO__
/* As in the stock pidin reader (0x7ccb), query available resident
 * memory with a non-signalling event. No threshold action or guest file. */
static int free_kib(unsigned long long *kib) {
    struct sigevent event;
    int id, error;
    uint64_t bytes;
    memset(&event, 0, sizeof(event));
    SIGEV_NONE_INIT(&event);
    id = procmgr_value_notify_add(PROCMGR_VALUE_FREE_MEM, 1, 0, &event);
    if (id == -1) return errno ? errno : EIO;
    bytes = procmgr_value_current(id);
    error = bytes == (uint64_t)-1 ? (errno ? errno : EIO) : 0;
    procmgr_event_notify_delete(id);
    if (!error) *kib = (unsigned long long)(bytes / 1024);
    return error;
}
#if GR86_ENABLE_BUS_WAIT
static void sample_memory(void) {
    unsigned long long kib;
    int error = free_kib(&kib);
    if (error) printf("GR86_RAM t=%ld unknown=%d\n", uptime(), error);
    else printf("GR86_RAM t=%ld resident_free_kib=%llu\n", uptime(), kib);
}
#endif

/* Only the existing paths observer requests these snapshots. Before PRCM
 * the CPU sampler has not started. Find the early images once, then recheck
 * only those instances. No command lines, process memory or IDs are logged. */
static const char *const early_names[] = {
    "pps", "mqueue", "PDMD", "devc-metermid", "screen", "gpu_drv", "MIDDraw"
};
struct early_instance {
    pid_t pid;
    unsigned long long birth;
};
static void early_find(struct early_instance *found, int *state, long start) {
    DIR *dir;
    unsigned matched = 0;
    limit_ipc();
    dir = opendir("/proc");
    if (!dir) return;
    for (unsigned n = 0; n < 192 && matched < COUNT(early_names); ++n) {
        char path[64], *end;
        struct dirent *entry;
        const char *image;
        procfs_info info;
        long pid, now = uptime();
        int fd;
        if (now < start || now - start >= 2) break;
        limit_ipc();
        entry = readdir(dir);
        if (!entry) break;
        pid = strtol(entry->d_name, &end, 10);
        if (*end || pid <= 0 || (pid_t)pid != pid) continue;
        snprintf(path, sizeof(path), "/proc/%ld/as", pid);
        limit_ipc();
        fd = open(path, O_RDONLY);
        if (fd < 0) continue;
        image = program(fd);
        for (unsigned i = 0; i < COUNT(early_names); ++i) {
            if (found[i].pid || strcmp(image, early_names[i])) continue;
            limit_ipc();
            if (!devctl(fd, DCMD_PROC_INFO, &info, sizeof(info), NULL) &&
                info.pid == pid && info.num_threads > 0) {
                found[i].pid = info.pid;
                found[i].birth = info.start_time;
                state[i] = 1;
                ++matched;
            }
            break;
        }
        limit_ipc();
        close(fd);
    }
    limit_ipc();
    closedir(dir);
}
/* A lost instance does not exclude a replacement or identify an exit cause. */
static int early_same(const struct early_instance *old) {
    char path[64];
    procfs_info info;
    int fd, rc;
    if (!old->pid) return -1;
    snprintf(path, sizeof(path), "/proc/%d/as", (int)old->pid);
    limit_ipc();
    fd = open(path, O_RDONLY);
    if (fd < 0) return errno == ENOENT || errno == ESRCH ? 0 : -1;
    limit_ipc();
    rc = devctl(fd, DCMD_PROC_INFO, &info, sizeof(info), NULL);
    limit_ipc();
    close(fd);
    if (rc || info.pid != old->pid) return -1;
    return info.start_time == old->birth && info.num_threads > 0;
}
static void *early_sample(void *phase) {
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static struct early_instance found[COUNT(early_names)];
    static int initialized;
    int state[COUNT(early_names)], initial;
    unsigned long long kib;
    long start;
    /* Only the detached observers serialize. The path loop never waits. */
    pthread_mutex_lock(&lock);
    start = uptime();
    long long available = free_kib(&kib) ? -1 : (long long)kib;
    initial = !initialized;
    for (unsigned i = 0; i < COUNT(early_names); ++i)
        state[i] = initial ? -1 : early_same(&found[i]);
    if (initial && start >= 0) early_find(found, state, start);
    initialized = 1;
    pthread_mutex_unlock(&lock);
    printf("GR86_TRACE_EARLY t=%ld phase=%s initial=%d free_kib=%lld pps=%d mqueue=%d pdmd=%d metermid=%d screen=%d gpu=%d mid=%d\n",
           start, (const char *)phase, initial, available, state[0], state[1], state[2],
           state[3], state[4], state[5], state[6]);
    return NULL;
}
static int early_resource(const char *path) {
    return !strcmp(path, "/pps") || !strcmp(path, "/dev/mqueue") ||
           !strcmp(path, "/dev/MeterCom") || !strcmp(path, "/pps/pdmd/server") ||
           !strcmp(path, "/dev/ser3") || !strcmp(path, "/dev/i2c5");
}
static void early_schedule(unsigned sample, int meter, int lost, int complete) {
    static int baseline, done;
    static unsigned follow;
    const char *phase;
    pthread_t worker;
    if (done) return;
    if (follow) {
        if (sample < follow) return;
        phase = "follow";
        done = 1;
    } else if (complete || sample >= 60) {
        done = 1;
        return;
    } else if (lost) {
        phase = "loss";
        follow = sample + 2;
    } else if (meter && !baseline) {
        phase = "meter";
        baseline = 1;
    } else return;
    if (!pthread_create(&worker, NULL, early_sample, (void *)phase)) pthread_detach(worker);
}
#endif

static int sample_paths(const char *const *list, unsigned count, int controller) {
    int prior[count];
    unsigned sample, i;
    for (sample = 0; ; ++sample) {
        unsigned ready = 0;
#ifdef __QNXNTO__
        int meter = 0, lost = 0, complete = 0;
#endif
        if (!controller) {
            read_sc_events();
            read_stc_events();
            read_canmid_events();
#ifdef __QNXNTO__
            observe_router();
#if GR86_ENABLE_ROUTER_STATUS
            gr86_router_status_sample();
            if (sample % 2 == 0) sample_wfd();
#endif
#if GR86_ENABLE_BUS_WAIT
            if (sample % 3 == 0) gr86_bus_wait_sample();
            if (sample % 5 == 0) sample_memory();
#endif
#endif
        }
        for (i = 0; i < count; ++i) {
            struct stat st;
#ifdef __QNXNTO__
            limit_ipc();
#endif
            int rc = stat(list[i], &st) == 0 ? 0 : errno;
            if (rc == 0) ++ready;
            if (sample == 0 || rc != prior[i]) {
#ifdef __QNXNTO__
                if (!controller && sample < 60) {
                    if (!rc && !strcmp(list[i], "/dev/shmem/platform/firstMeterDrawing")) meter = 1;
                    if (!rc && !strcmp(list[i], "/dev/shmem/slm_complete")) complete = 1;
                    if (sample && !prior[i] && (rc == ENOENT || rc == ESRCH) &&
                        early_resource(list[i])) lost = 1;
                }
#endif
                printf("%s t=%ld errno=%d %s\n", controller ? "GR86_TRACE_RX_PATH" :
                       "GR86_TRACE_PATH", uptime(), rc, list[i]);
                prior[i] = rc;
            }
        }
#ifdef __QNXNTO__
        if (!controller) early_schedule(sample, meter, lost, complete);
#endif
        if (controller && ready == count) {
#ifdef __QNXNTO__
            struct stat st;
            limit_ipc();
            if (stat("/dev/mqueue/slc_mq_req", &st) == 0) return 0;
            if (receiver_waiting()) {
                /* Only this helper version offers later observations. The
                 * host stops on the first matching confirmation. */
                printf("GR86_TRACE_RX_WAITING t=%ld\n", uptime());
            }
#else
            return 0;
#endif
        }
        if (!controller && sample % 10 == 0)
            printf("GR86_TRACE_SAMPLE t=%ld n=%u\n", uptime(), sample);
        sleep(1);
    }
    return 0;
}

static const char *const component[] = {
    "fhi-init", "psm", "PRCM_SYSTEM_REBOOT_CHECKED", "PRCM", "PBM",
    "pfs_sync_backup", "pfs_backup", "LPDM", "MeterService", "resource_monitor",
    "slm_complete", "SlaveController", "WindowRouter", "WindowProxy",
    "windowrouter", "windowproxy", "druf", "LocSNS", "meterready",
    "ButtonDispatcher", "pps", "xm_uartbridge", "dlt-daemon", "mTouch",
    "ServiceBus", "ServiceManager", "AnimationManager", "can_started", "tmd_started",
    "TimeManager", "tmm", "system_setting", "sinf", "RoutingAdapterAMP", "acn", "tmd",
    "CANMID_UART", "can-started", "stc", "vsi", "PDMD"
};
static const char *const action[] = {
    "[START]", "[start]", "[WAIT]", "[wait]", "[END]", "[STOP]", "[stop]", "[ADOPT]"
};
static const char *const notice[] = {
    "EXFM_reqHardRest(): CAUSE HARDWARE RESET!",
    "CAUSE HARDWARE RESET! user=PBM,", "CAUSE HARDWARE RESET! user=PRCM,",
    "CAUSE HARDWARE RESET! user=WindowRouter,", "CAUSE HARDWARE RESET! user=SlaveController,",
    "EXFM_compSystemBoot", "RESET_FAILED",
    "Start monitoring (2200ms)", "init_egl", "setup_screen", "create_surface",
    "Initialization is finished.", "No update frame", "Compare failed (glReadPixels)",
    "Compare failed (screen_read_window)", "Failed to redraw", "Request Hard-Reset.",
    "Perform HARD-RESET", "waitfor() is NG.", "RegisterStartedProcessMonitoring",
    "waitfor() failed.", "SLM boot failed.", "EXFM process startup failed",
    "executed StartWatchDog()", "recv EXFM_UART_RECV_EVENT_BOOT_REQ",
    "EXFM_init", "PreStart", "patch for No UART env", "-> registered",
    "EXFM_getBootFactor NG", "EXFM_getResultAllDef NG", "Activate Send Error",
    "Activate End,NextState StartUp", "WaitSocketConnect", "failed to SLM Start in time.",
    "failed to register in time.", "failed to activate in time.", "-> activated",
    "GR86 A14 emulator board, VMware SVGA", "PBM Manifest for 20SBR common",
    "### SystemReset request hardReset ###",
    "### PSM process Exit! ### signal:",
    "uartReceive is abnormal.", "NotifyReady received via servicebus",
    "Accepted NotifyReady due to statusID", "PowerEvent Changed from EXFM",
    "Ignored NotifyReady", "SelfNotifyReadyTimer emit notifyready",
    "VIEW_MODE_OPENING_CENTER", "VIEW_MODE_AIR", "VIEW_MODE_BLACK"
};
static const char *const monitored[] = {
    "drm-intel-gp12-gvtg", "devc-serpci", "pps", "gpuhighpri1",
    "gpuhighpri3", "devc-metermid", "MeterCore", "cam", "gpu_drv", "unknown"
};

static int filter_events(void) {
    char line[4096];
    unsigned seen[COUNT(notice)] = {0};
    unsigned missing[COUNT(monitored)] = {0};
    unsigned restarted[COUNT(psm_labels)] = {0};
    unsigned waits[COUNT(component)] = {0};
    unsigned emitted = 0, i, j, n = 0;
    unsigned reset_seen[10] = {0};
    while (fgets(line, sizeof(line), stdin)) {
        const char *restart = gr86_psm_restart_label(line);
        if (restart) {
            for (i = 0; i < COUNT(psm_labels); ++i)
                if (restart == psm_labels[i] && !restarted[i]++)
                    printf("GR86_TRACE_PSM t=%ld restart=%s\n", uptime(), restart);
        }
        if (++n == 1 || n % 5000 == 0)
            printf("GR86_TRACE_LOG t=%ld records=%u\n", uptime(), n);
        if (strstr(line, "EXFM_reqHardRest(): CAUSE HARDWARE RESET!")) {
            /* The reset API logs the caller and a numeric factor.
             * Keep only the documented PSM/PBM/graphics factors and labels.
             * Never forward a free-form process or caller string. */
            static const char *const allowed[] = {
                "PBM", "gpuhighpri2", "graphic-lockup-monitor",
                "PRCM", "gpuhighpri5", "exfm", "psm", "PSM", "other"
            };
            char token[72];
            unsigned who, factor = 9, bit;
            const char *key = strstr(line, ", factor=");
            if (key && (key[9] == '0' || key[9] == '1' || key[9] == '5') &&
                (key[10] < '0' || key[10] > '9')) factor = (unsigned)(key[9] - '0');
            for (who = 0; who + 1 < COUNT(allowed); ++who) {
                snprintf(token, sizeof(token), "user=%s,", allowed[who]);
                if (strstr(line, token)) break;
            }
            bit = 1U << factor;
            if (!(reset_seen[who] & bit)) {
                reset_seen[who] |= bit;
                printf("GR86_TRACE_RESET t=%ld caller=%s factor=%s\n",
                       uptime(), allowed[who], factor == 0 ? "0" : factor == 1 ? "1" :
                       factor == 5 ? "5" : "other");
            }
        }
        for (i = 0; i < COUNT(notice); ++i) {
            if (!seen[i] && strstr(line, notice[i])) {
                printf("GR86_TRACE_NOTICE t=%ld %s\n", uptime(), notice[i]);
                seen[i] = 1;
            }
        }
        if (strstr(line, "isnot EXIST!! -> Perform HARD-RESET")) {
            for (i = 0; i + 1 < COUNT(monitored); ++i)
                if (strstr(line, monitored[i])) break;
            if (!missing[i]++)
                printf("GR86_TRACE_PBM t=%ld missing=%s\n", uptime(), monitored[i]);
        }
        if (emitted >= 128 || !strchr(line, '[')) continue;
        for (i = 0; i < COUNT(action); ++i) {
            const char *p = strstr(line, action[i]);
            if (!p) continue;
            p += strlen(action[i]);
            p += strspn(p, " \t\"");
            for (j = 0; j < COUNT(component); ++j) {
                size_t len = strlen(component[j]);
                if (strncmp(p, component[j], len) || !strchr(" \t\"\r\n", p[len])) continue;
                if ((i == 2 || i == 3) && waits[j]++) break;
#ifdef __QNXNTO__
                if (i < 2) on_start(component[j], p);
#endif
                printf("GR86_TRACE_SLM t=%ld %s %s status=%s\n", uptime(), action[i],
                       component[j], strstr(p, " - pid ") ? "pid" :
                       strstr(p, " - Success") ? "success" :
                       strstr(p, "No such file") ? "enoent" :
                       strstr(p, "Permission denied") ? "eacces" :
                       strstr(p, "Exec format") ? "enoexec" :
                       strstr(p, "timed out") ? "timeout" : "unclassified");
                ++emitted;
                break;
            }
            break;
        }
    }
    printf("GR86_TRACE_LOG_END records=%u error=%d\n", n, !!ferror(stdin));
    return !!ferror(stdin);
}

/* Optional DLT client output is consumed in this guest only. A match
 * means the stock daemon delivered that label, possibly out of its
 * backlog. Neither attributes nor untrusted text are copied to stdout.
 * 't' measures receipt, not the time the original event occurred. */
static int filter_home_dlt(void) {
    static const struct { const char *literal, *event; } match[] = {
        {"PowerEvent Changed from EXFM", "power_change"},
        {"PowerEvent received.", "power_receive"},
        {"Invalid Power state.", "power_invalid"},
        {"call responseActivate", "response_activate"},
        {"VIEW_MODE_OPENING_CENTER", "opening_center"},
        {"OpeningAnimation_CID", "opening_cid"},
        {"VIEW_MODE_TOUCHREDIRECTOR", "touch_redirector"},
        {"VIEW_MODE_AIR", "air_mode"},
        {"VIEW_MODE_BLACK", "black_mode"},
        {"Opening has already started or finished", "opening_repeat"},
        {"foreground and is terminated", "foreground_terminated"},
        {"new foregrounder", "new_foreground"},
        {"SelfNotifyReadyTimer started", "self_ready_start"},
        {"SelfNotifyReadyTimer can not start", "self_ready_start_failed"},
        {"SelfNotifyReadyTimer emit notifyready", "self_ready"},
        {"SelfNotifyReadyTimer don't emit notifyready", "self_not_ready"},
        {"Stop SelfNotifyReadyTimer", "self_ready_stop"},
        {"Give up waiting for complete", "transition_timed_out"},
        {"No route match to routercontroller", "no_route"},
        {"Cannot accept requestMode", "mode_rejected"},
        {"NotifyReady received via servicebus. ModeID: 5 ", "air_ready_rx"},
        {"NotifyReady received via servicebus", "ready_rx"},
        {"Accepted NotifyReady due to statusID", "ready_accepted"},
        {"Ignored NotifyReady", "ready_ignored"},
        {"[SYS][Ret] set_ptr->Initialize() OK", "setting_init_ok"},
        {"[SYS][Ret] set_ptr->Initialize() NG", "setting_init_failed"},
        {"[SYS][Ret] set_ptr->Start() OK", "setting_start_ok"},
        {"[SYS][Ret] set_ptr->Start() NG", "setting_start_failed"},
        {"[INF][Get]inf_get_scrollpos", "setting_scroll_get"},
        {"[INF][Get]Result. ScrollIndex=", "setting_scroll_result"},
        {"SSSVC_send_reply_scrollindex. ReplyReturn = False", "setting_scroll_reply_failed"},
        {"LocalTime", "local_time_label"},
        {"ClkDestInfo", "clock_dest_label"},
        {"OutsideTemperature", "temp_label"},
        {"Param_Current_Indata", "vehicle_input_label"},
        /* Stock CarPlay lifecycle labels. Never emit the associated DLT
         * attributes, which may include phone or session identifiers. */
        {"OnModesChanged", "carplay_modes_changed"},
        {"OnSessionStart", "carplay_session_start"},
        {"OnSessionEnd", "carplay_session_end"},
        {"CarPlayService.State_Notification", "carplay_state_notification"},
        /* QNX update status categories. Keep all parameters and IDs local. */
        {"Mirror Service initialize is failed.", "mirror_service_failed"},
        {"Qmvup_get_qnx_hardlink_status", "selector_check"},
        {"qnx hardlink err", "selector_error"},
        {"mount kind param err", "mirror_mount_error"},
        {"QMvup_start_tcpcom_server", "updater_transport_start"},
        {"QMvup_tcpcom_do_action", "updater_action"},
        {"Call during mirroring", "mirror_pending"},
        {"gs_mirror_info.resume:", "mirror_resume"},
        {"Qrpvcup_uart_repro_switch", "switch_call"},
        {"received repro change req from linux.", "switch_from_linux"},
        {"sent repro change req to vncpu.", "switch_to_controller"},
        {"repro change req trans NG.", "switch_transmit_error"},
        {"repro change req ack false.", "switch_not_acked"},
        {"repro change req timeout.", "switch_timeout"},
        {"received repro change res from vncpu.", "switch_reply"},
        {"repro switch res message result:", "switch_response"},
        {"repro switch is failed.", "switch_error"},
        {"uart switch result:", "switch_result"},
        {"sent repro change res to linux.", "switch_to_linux"}
    };
    unsigned seen[COUNT(match)] = {0};
    unsigned long rows = 0;
    char line[4096];
    unsigned i;
    while (fgets(line, sizeof(line), stdin)) {
        if (++rows == 1 || rows == 1000 || rows % 50000 == 0)
            printf("GR86_HOME_DLT t=%ld lines=%lu\n", uptime(), rows);
        for (i = 0; i < COUNT(match); ++i)
            if (seen[i] < 8 && strstr(line, match[i].literal))
                printf("GR86_HOME_DLT t=%ld event=%s occurrence=%u\n",
                       uptime(), match[i].event, ++seen[i]);
    }
    printf("GR86_HOME_DLT t=%ld end=%lu error=%d\n", uptime(), rows, !!ferror(stdin));
    if (ferror(stdin)) return 1;
    /* An early exit without a recognizable record may be the daemon
     * creating its local FIFO before binding the loopback listener. */
    for (i = 0; i < COUNT(match); ++i) if (seen[i]) return 0;
    return 3;
}

#ifdef __QNXNTO__
/* This is a board variant, not a service override. On the split pair,
 * Linux occupies no QNX processors. Keep the original SLM instance, XML,
 * process ID, priorities and all driver affinity settings. */
static int start_animation_slm(int argc, char **argv) {
    static const char *const expected[] = {
        "/usr/sbin/slm", "-vvvv", "-p11", "-sfhi-animation-init", "-C", "-T10000",
        "-x", "none", "-r", "none", "-n", "/dev/slm_anim", "-V",
        "/usr/local/base/etc/slm-config-animation.xml"
    };
    unsigned before[3] = {1, 0, 0}, select[3] = {1, 15, 15}, after[3] = {1, 0, 0};
    int result = 0;
    if ((size_t)argc != COUNT(expected)) return 2;
    for (int i = 0; i < argc; ++i) if (strcmp(argv[i], expected[i])) return 2;
    if (access("/dev/shmem/loaderfat/adapter/animation-cpus", F_OK)) return 2;
    if (_syspage_ptr->num_cpu != 4) result = EINVAL;
    else if (ThreadCtl(_NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT, before) == -1) result = errno;
    else if (before[1] != 3 || before[2] != 3) result = EINVAL;
    else if (ThreadCtl(_NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT, select) == -1) result = errno;
    else if (ThreadCtl(_NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT, after) == -1) result = errno;
    else if (after[1] != 15 || after[2] != 15) result = EIO;
    printf("GR86_ANIMATION_CPUS t=%ld old=%x/%x new=%x/%x error=%d\n", uptime(),
           before[1], before[2], after[1], after[2], result);
    execv(expected[0], argv);
    return 126;
}
#endif

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
#ifdef __QNXNTO__
    if (argc >= 3 && !strcmp(argv[1], "animation-cpus"))
        return start_animation_slm(argc - 2, argv + 2);
    if (argc == 2 && !strcmp(argv[1], "controller"))
        printf("GR86_TRACE_CLOCK cpus=%u rate=%u scale=%d intr=%d\n",
               (unsigned)_syspage_ptr->num_cpu, (unsigned)SYSPAGE_ENTRY(qtime)->timer_rate,
               (int)SYSPAGE_ENTRY(qtime)->timer_scale, (int)SYSPAGE_ENTRY(qtime)->intr);
#endif
    if (argc == 2 && !strcmp(argv[1], "controller"))
        return sample_paths(controller_paths, COUNT(controller_paths), 1);
    if (argc == 2 && !strcmp(argv[1], "paths"))
        return sample_paths(paths, COUNT(paths), 0);
    if (argc == 2 && !strcmp(argv[1], "events")) return filter_events();
    if (argc == 2 && !strcmp(argv[1], "home-dlt")) return filter_home_dlt();
    return 2;
}
