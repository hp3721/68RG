/* A14 kernel and its SDIO modules on an isolated RAM filesystem.
 * No radio RF, network or persistent device. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#ifdef HYDRA_PRIMARY
#include <sys/klog.h>
#endif
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int load_driver(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    int error = fd < 0 ? errno : 0;
    if (fd >= 0) {
        if (syscall(SYS_finit_module, fd, "", 0) < 0) error = errno;
        close(fd);
    }
    printf("GR86_LAB_MODULE module=%s error=%d\n", path + 1, error);
    return error;
}

struct census {
    int entries, common, data, same_slot;
};

static struct census count_devices(const char *path)
{
    DIR *d = opendir(path);
    struct census result = {0};
    if (!d) return (struct census){-1, -1, -1, -1};
    char common_slot[256] = {0}, data_slot[256] = {0};
    struct dirent *p;
    errno = 0;
    while ((p = readdir(d)) != NULL) {
        if (p->d_name[0] == '.') continue;
        ++result.entries;
        /* A14 sdioemb_linux_add_func uses "%s.%d" for the device
         * name. Function zero is the common register area. */
        const char *dot = strrchr(p->d_name, '.');
        if (!dot || dot == p->d_name) continue;
        size_t len = (size_t)(dot - p->d_name);
        if (len >= sizeof common_slot) continue;
        if (!strcmp(dot, ".0")) {
            ++result.common;
            memcpy(common_slot, p->d_name, len);
            common_slot[len] = 0;
        } else if (!strcmp(dot, ".1")) {
            ++result.data;
            memcpy(data_slot, p->d_name, len);
            data_slot[len] = 0;
        }
    }
    int failed = errno;
    closedir(d);
    result.same_slot = result.common == 1 && result.data == 1 &&
                       !strcmp(common_slot, data_slot);
    return failed ? (struct census){-1, -1, -1, -1} : result;
}

static long elapsed_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    return now.tv_sec * 1000L + now.tv_nsec / 1000000L;
}

static int bound(void)
{
    return access("/sys/bus/pci/drivers/slot_shc/0000:00:1e.0", F_OK) == 0;
}

#ifdef HYDRA_PRIMARY
enum {
    EV_INIT = 1u << 3, EV_QUERY = 1u << 4, EV_ADDED = 1u << 5,
    EV_READY = 1u << 6, EV_FAILED = 0xff80u,
    EV_CLOCK = 1u << 16, EV_WALK = 1u << 17
};
/* Only inspect normal driver milestones in this bare guest. Never emit
 * kernel text, buffer contents, addresses or controller data. */
static unsigned primary_progress(long now)
{
    static const struct { const char *marker, *name; } events[] = {
        {"CSR Hydra chip driver v", "core_loaded"},
        {"hsp: F1: inserted", "primary_inserted"},
        {"hsp: F1: v", "primary_setup"},
        {"SM state --> HYDRA_SM_CHIP_INIT_PENDING", "init_request"},
        {"SM state --> HYDRA_SM_QUERY_SERVICES_PENDING", "service_query"},
        {"added service with provider", "service_added"},
        {"SM state --> HYDRA_SM_INITIALISED", "manager_initialized"},
        {"hydra_service_manager_thread has timed out", "manager_timeout_unknown"},
        {"hsp: insert failed", "insert_failed"},
        {"unable to enable function", "enable_failed"},
        {"failed to write chip awake", "wake_failed"},
        {"control command write failed", "control_failed"},
        {"from-host write failed", "command_failed"},
        {"not enough memory", "allocation_failed"},
        {"chip creation failed", "chip_failed"},
        {"Kernel panic", "kernel_failure"},
        {"hydra: hsp sdio max clock request", "clock_requested"},
        {"hydra: hydra_service_manager_thread waits", "manager_walk_complete"},
        {"hydra: hydra_ccp_host_ready_ind ready", "host_ready_called"},
        {"hydra_sdio: SDIO clock limit", "clock_limit"},
        {"HYDRA_SERVICE_START_REQUESTED", "start_request"},
        {"HYDRA_SERVICE_START_PENDING_RECEIVED", "start_pending"},
        {"HYDRA_SERVICE_STARTED", "service_started"},
        {"hydra_service_start has timed out", "service_timeout_unknown"},
    };
    static char text[131072];
    static unsigned seen;
    int len = klogctl(3, text, sizeof(text) - 1);
    if (len < 0) {
        if (!seen) printf("GR86_LAB_PRIMARY ms=%ld event=log_unknown\n", now);
        seen |= 1u << 31;
        return seen;
    }
    text[len] = 0;
    for (size_t i = 0; i < sizeof events / sizeof events[0]; ++i) {
        if (!(seen & (1u << i)) && strstr(text, events[i].marker)) {
            seen |= 1u << i;
            printf("GR86_LAB_PRIMARY ms=%ld event=%s\n", now, events[i].name);
        }
    }
    return seen;
}
#endif

#ifdef HYDRA_BT_CLASS
/* Match the child, its class-specific attribute and the driver on that
 * same child. Never open info, enable, the TTY or /dev/ptap. */
static int proxy_attached(long now)
{
    const char *base = "/sys/bus/hydra/devices";
    const char *driver = "/sys/bus/hydra/drivers/linux_proxy";
    struct stat target, candidate;
    int registered = !stat(driver, &target);
    DIR *d = opendir(base);
    int count = 0, attr = 0, matches = 0;
    if (!d) return 0;
    for (;;) {
        errno = 0;
        struct dirent *p = readdir(d);
        if (!p) break;
        if (p->d_name[0] == '.') continue;
        ++count;
        char path[300];
        snprintf(path, sizeof path, "%s/enable", p->d_name);
        if (faccessat(dirfd(d), path, F_OK, 0)) continue;
        ++attr;
        snprintf(path, sizeof path, "%s/driver", p->d_name);
        if (registered && !fstatat(dirfd(d), path, &candidate, 0) &&
            target.st_dev == candidate.st_dev && target.st_ino == candidate.st_ino)
            ++matches;
    }
    int failed = errno;
    closedir(d);
    if (failed) return 0;
    static int last_count = -1, last_attr, last_registered, last_matches;
    if (count != last_count || attr != last_attr || registered != last_registered ||
        matches != last_matches) {
        printf("GR86_LAB_PROXY ms=%ld registered=%d children=%d has_enable=%d bound=%d\n",
               now, registered, count, attr, matches);
        last_count = count;
        last_attr = attr;
        last_registered = registered;
        last_matches = matches;
    }
    return count == 1 && attr == 1 && matches == 1;
}
#endif

static void observe(void)
{
    if (mount("proc", "/proc", "proc", 0, "") ||
        mount("sysfs", "/sys", "sysfs", 0, "")) {
        printf("GR86_LAB_INIT mount_error=%d\n", errno);
        return;
    }
    if (load_driver("/oska.ko") || load_driver("/sdio.ko")) return;
#ifdef HYDRA_PRIMARY
    if (load_driver("/hydra_core.ko") || load_driver("/hydra_sdio.ko")) return;
#endif
#ifdef HYDRA_BT_CLASS
    if (load_driver("/hydra_proxy.ko")) return;
#endif
    if (load_driver("/slot_shc.ko")) return;

    /* Stop on enumeration. A deadline ends observation, never establishes
     * that a host or card is incapable of working. */
    long start = elapsed_ms();
    struct census last = {-2, -2, -2, -2};
    int last_bound = -1;
    for (;;) {
        long now = elapsed_ms();
        int claimed = bound();
        struct census n = count_devices("/sys/bus/sdioemb/devices");
        if (n.entries != last.entries || n.common != last.common ||
            n.data != last.data || n.same_slot != last.same_slot || claimed != last_bound) {
            printf("GR86_LAB_BUS ms=%ld claimed=%d bus_entries=%d f0=%d f1=%d same_slot=%d\n",
                   now, claimed, n.entries, n.common, n.data, n.same_slot);
            last = n;
            last_bound = claimed;
        }
#ifdef HYDRA_PRIMARY
        unsigned progress = primary_progress(now);
        const unsigned ready = EV_INIT | EV_QUERY | EV_READY | EV_CLOCK | EV_WALK;
        int initialized = (progress & ready) == ready &&
                          !(progress & (EV_FAILED | (1u << 23) | (1u << 31))) &&
                          n.entries == 2 && n.same_slot == 1 && claimed;
#ifdef HYDRA_BT_CLASS
        if (proxy_attached(now) && initialized && (progress & EV_ADDED)) {
            puts("GR86_LAB_RESULT proxy_bound");
#else
        if (initialized && !(progress & EV_ADDED)) {
            puts("GR86_LAB_RESULT idle_manager_initialized");
#endif
            return;
        }
#else
        if (n.entries == 2 && n.same_slot == 1 && claimed) {
            puts("GR86_LAB_RESULT enumerated");
            return;
        }
#endif
        if (start < 0 || now < 0 || now - start >= 8000) {
            puts("GR86_LAB_RESULT timeout_unknown");
            return;
        }
        usleep(25000);
    }
}

int main(void)
{
    if (getpid() != 1) return 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("GR86_LAB_INIT ram_only");
    observe();
    puts("GR86_LAB_INIT poweroff");
    reboot(RB_POWER_OFF);
    return 1;
}
