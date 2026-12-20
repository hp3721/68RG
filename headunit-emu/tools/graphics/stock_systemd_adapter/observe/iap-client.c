/* Opt-in A14 emulator client. The list and route observers never subscribe.
 * Only the separately built projection profile handles a selected request. */
#define _GNU_SOURCE
#include "broker.h"
#ifdef GR86_IAP_ROUTE
#include "iap-route-watch.h"
#endif
#ifdef GR86_IAP_PROJECTION
#include "iap-projection.h"
#endif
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
    stopping=1;
}

static void report(const char *state)
{
    struct timespec t;
    if (!clock_gettime(CLOCK_BOOTTIME, &t))
        dprintf(3, "GR86_IAP_CLIENT t=%ld state=%s\n", (long)t.tv_sec, state);
}

#ifdef GR86_IAP_ROUTE
static void route_report(const char *state)
{
    struct timespec t;
    if (!clock_gettime(CLOCK_BOOTTIME,&t))
        dprintf(3,"GR86_IAP_ROUTE t=%ld state=%s\n",(long)t.tv_sec,state);
}
#endif

/* Read only the manager-provided process number, not a process list. The
 * approved broker client independently verifies AF_UNIX type and peer PID. */
static pid_t service_pid(void)
{
    char line[64], path[64], exe[128];
    const char prefix[]="MainPID=";
    if (!fgets(line, sizeof line, stdin) || strncmp(line,prefix,sizeof prefix-1) ||
        getchar()!=EOF || ferror(stdin)) return 0;
    const char *s=line+sizeof prefix-1;
    if (*s<'1' || *s>'9') return 0;
    int number=0;
    while (*s>='0' && *s<='9') {
        int digit=*s++-'0';
        if (number>(INT_MAX-digit)/10) return 0;
        number=number*10+digit;
    }
    if (strcmp(s,"\n") || number<2) return 0;
    snprintf(path,sizeof path,"/proc/%d/exe",number);
    ssize_t n=readlink(path,exe,sizeof exe);
    const char expected[]="/bin/iap2_service";
    if (n!=(ssize_t)(sizeof expected-1) || memcmp(exe,expected,sizeof expected-1)) return 0;
    return number;
}

static bool watch(cp_broker *broker)
{
    struct pollfd p[2]={{.fd=broker->fd,.events=POLLIN},{.fd=-1}};
    sigset_t blocked,previous;
    if (sigemptyset(&blocked) || sigaddset(&blocked,SIGTERM) ||
        sigprocmask(SIG_BLOCK,&blocked,&previous)) return false;
    bool ok=true;
#ifdef GR86_IAP_ROUTE
    gr86_route route;
    gr86_route_open(&route,broker,route_report);
#endif
#ifdef GR86_IAP_PROJECTION
    route.lifetime_fd=3;
    int marker=route.input.fd>=0?gr86_projection_ready():-1;
    if (marker<0) ok=false;
#endif
    if (ok) report("ready");
    while (ok && !stopping) {
#ifdef GR86_IAP_PROJECTION
        /* Either the drained list or the telephone submit can arrive last. */
        if ((route.matched && !gr86_projection_run(&route,&previous,&stopping)) ||
            route.input.fd<0) {
            ok=false;
            break;
        }
        if (stopping) break;
#endif
#ifdef GR86_IAP_ROUTE
        p[1]=route.input;
#endif
        /* No polling delay. Unmask SIGTERM atomically with the wait. */
        int n=ppoll(p,2,NULL,&previous);
        if (n<0 && errno==EINTR) continue;
        if (n<1) { ok=false; break; }
#ifdef GR86_IAP_ROUTE
        if (p[1].revents) gr86_route_read(&route,p[1].revents);
#endif
        if (!p[0].revents) continue;
        uint32_t candidate=0;
        cp_broker_notice notice;
        cp_list_result result=cp_broker_observe(broker,&candidate,&notice);
#ifdef GR86_IAP_ROUTE
        gr86_route_notice(&route,&notice,candidate);
#endif
        if (result==CP_LIST_ERROR) { ok=false; break; }
        if (notice.kind==CP_NOTICE_LIST) report("list");
        if (result==CP_LIST_BLUETOOTH && candidate) report("bluetooth");
        if (notice.cleared) report("cleared");
    }
#ifdef GR86_IAP_PROJECTION
    if (marker>=0) close(marker);
#endif
#ifdef GR86_IAP_ROUTE
    gr86_route_close(&route);
#endif
    return sigprocmask(SIG_SETMASK,&previous,NULL)==0 && ok;
}

int main(void)
{
    struct sigaction action={.sa_handler=stop};
    if (sigemptyset(&action.sa_mask) || sigaction(SIGTERM,&action,NULL)) return 1;
    cp_broker broker=CP_BROKER_INIT;
    pid_t pid=service_pid();
    if (!pid) {
        report("manager_unknown");
        return 1;
    }
    bool ok=cp_broker_open(&broker,pid);
    if (!ok) report("open_unknown");
    else if (!watch(&broker)) {
        report("stream_unknown");
        ok=false;
    }
    if (!cp_broker_close(&broker)) {
        report("close_unknown");
        return 1;
    }
    if (ok) report("closed");
    return ok ? 0 : 1;
}
