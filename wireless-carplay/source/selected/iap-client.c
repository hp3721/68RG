/* Follow the selected Bluetooth route through the factory iAP2 broker. */
#define _GNU_SOURCE
#include "trace.h"
#include "broker.h"
#include "iap-route-watch.h"
#include "iap-projection.h"
#include "systemd_ready.h"
#include "peer_identity.h"
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;

static void stop(int sig)
{
    (void)sig;
    stopping = 1;
}

static void report(const char *state)
{
    selected_event("client", state, 0, 0);
    struct timespec t;
    if (!clock_gettime(CLOCK_BOOTTIME, &t))
        dprintf(2, "GR86_IAP_CLIENT t=%ld state=%s\n", (long)t.tv_sec, state);
}

static void route_report(const char *state)
{
    selected_event("route", state, 0, 0);
    struct timespec t;
    if (!clock_gettime(CLOCK_BOOTTIME, &t))
        dprintf(2, "GR86_IAP_ROUTE t=%ld state=%s\n", (long)t.tv_sec, state);
}

/* Read only the manager-provided process number, not a process list. The
 * approved broker client independently verifies AF_UNIX type and peer PID. */
static pid_t service_pid(void)
{
    char line[64];
    const char prefix[] = "MainPID=";
    if (!fgets(line, sizeof line, stdin) || strncmp(line, prefix, sizeof prefix - 1) ||
        getchar() != EOF || ferror(stdin))
        return 0;
    const char *s = line + sizeof prefix - 1;
    if (*s < '1' || *s > '9')
        return 0;
    int number = 0;
    while (*s >= '0' && *s <= '9') {
        int digit = *s++ - '0';
        if (number > (INT_MAX - digit) / 10)
            return 0;
        number = number * 10 + digit;
    }
    if (strcmp(s, "\n") || number < 2)
        return 0;
    char comm[32], cgroups[4096];
    if (!gr86_peer_read(number, "comm", comm, sizeof comm) || strcmp(comm, "iap2_service\n") ||
        !gr86_peer_read(number, "cgroup", cgroups, sizeof cgroups) ||
        !gr86_peer_service(cgroups, "iap2_service.service"))
        return 0;
    return number;
}

static bool watch(cp_broker *broker)
{
    struct pollfd p[3] = {{.fd = broker->fd, .events = POLLIN}, {.fd = -1}, {.fd = -1}};
    sigset_t blocked, previous;
    if (sigemptyset(&blocked) || sigaddset(&blocked, SIGTERM) ||
        sigprocmask(SIG_BLOCK, &blocked, &previous))
        return false;
    bool ok = true;
    gr86_route route;
    gr86_route_open(&route, broker, route_report);
    route.lifetime_fd = 2;
    /* On the vehicle, the telephone observer must actually attach before
     * the player may advertise wireless capability. A bound route socket
     * alone only proves that this process started. */
    int marker = -1;
    if (route.input.fd < 0) {
        report("route_open_failed");
        ok = false;
    }
    p[2] = (struct pollfd){.fd = marker, .events = POLLIN};
    if (ok) {
        report("awaiting_route");
    }
    while (ok && !stopping) {
        /* Either the drained list or the telephone submit can arrive last. */
        if ((route.matched && !gr86_projection_run(&route, marker, &previous, &stopping)) ||
            route.input.fd < 0) {
            report(route.input.fd < 0 ? "route_closed" : "projection_failed");
            ok = false;
            break;
        }
        if (stopping)
            break;
        p[1] = route.input;
        /* No polling delay. Unmask SIGTERM atomically with the wait. */
        int n = ppoll(p, 3, NULL, &previous);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 1) {
            report("poll_failed");
            ok = false;
            break;
        }
        if (p[2].revents && (p[2].revents != POLLIN || !gr86_projection_ready_drain(marker))) {
            report("marker_drain_failed");
            ok = false;
            break;
        }
        if (p[1].revents)
            gr86_route_read(&route, p[1].revents);
        if (route.attached && marker < 0 && route.input.fd >= 0) {
            marker = gr86_projection_ready();
            if (marker < 0) {
                report("marker_bind_failed");
                ok = false;
                break;
            }
            p[2] = (struct pollfd){.fd = marker, .events = POLLIN};
            if (!gr86_systemd_ready()) {
                report("notify_failed");
                ok = false;
                break;
            }
            report("route_attached");
        }
        if (!p[0].revents)
            continue;
        uint32_t candidate = 0;
        cp_broker_notice notice;
        cp_list_result result = cp_broker_observe(broker, &candidate, &notice);
        gr86_route_notice(&route, &notice, candidate);
        if (result == CP_LIST_ERROR) {
            report("broker_failed");
            ok = false;
            break;
        }
        if (notice.kind == CP_NOTICE_LIST)
            report("list");
        if (result == CP_LIST_BLUETOOTH && candidate)
            report("bluetooth");
        if (notice.cleared)
            report("cleared");
    }
    if (marker >= 0)
        close(marker);
    gr86_route_close(&route);
    return sigprocmask(SIG_SETMASK, &previous, NULL) == 0 && ok;
}

int main(void)
{
    struct sigaction action = {.sa_handler = stop};
    if (sigemptyset(&action.sa_mask) || sigaction(SIGTERM, &action, NULL))
        return 1;
    cp_broker broker = CP_BROKER_INIT;
    pid_t pid = service_pid();
    if (!pid) {
        report("manager_unknown");
        return 1;
    }
    report("starting");
    bool ok = cp_broker_open(&broker, pid);
    if (!ok)
        report("open_unknown");
    else if (!watch(&broker)) {
        report("stream_unknown");
        ok = false;
    }
    if (!cp_broker_close(&broker)) {
        report("close_unknown");
        return 1;
    }
    if (ok)
        report("closed");
    report(ok ? "exit_success" : "exit_failure");
    return ok ? 0 : 1;
}
