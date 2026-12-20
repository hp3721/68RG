/* A14 emulator projection only. The normal broker delivers the request.
 * The host approves the selected peer and the current AP independently. */
#define _GNU_SOURCE
#include "iap-projection.h"
#include "live_wifi_credential.h"
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static void report(const char *state)
{
    struct timespec t;
    if (!clock_gettime(CLOCK_BOOTTIME,&t))
        dprintf(3,"GR86_IAP_PROJECTION t=%ld state=%s\n",(long)t.tv_sec,state);
}

/* Existence only. The player has no control or data channel here. */
int gr86_projection_ready(void)
{
    static const struct sockaddr_un marker={
        .sun_family=AF_UNIX,.sun_path="\0gr86-a14-projection-ready"
    };
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd<0) return -1;
    if (bind(fd,(const struct sockaddr *)&marker,
             offsetof(struct sockaddr_un,sun_path)+sizeof("gr86-a14-projection-ready"))) {
        close(fd);
        return -1;
    }
    return fd;
}

static uint64_t now_ms(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return 0;
    return (uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;
}

static bool service_event(gr86_route *r,live_wifi_observer *o,bool *refreshed)
{
    cp_broker *b=r->broker;
    uint32_t tag;
    if (recv(b->fd,&tag,sizeof tag,MSG_PEEK|MSG_DONTWAIT)!=sizeof tag) return false;
    if (tag==3) {
        unsigned before=o->requests;
        if (!live_wifi_observer_event(o)) return false;
        if (!before && o->requests) report("requested");
        return true;
    }

    /* As in the bench listener, permit one independently reproved refresh
     * of the same live selection before any request. A readable broker
     * cannot pass the idle check until after dispatch. */
    uint64_t prior=b->generation;
    bool proved=prior && !b->pending && b->route==o->local_id &&
        b->last_connection==r->serial && b->expected_generation==prior &&
        !memcmp(b->remote,r->remote,sizeof b->remote);
    cp_broker_notice notice;
    uint32_t candidate=0;
    cp_list_result result=cp_broker_observe(b,&candidate,&notice);
    struct pollfd control=r->input;
    if (result==CP_LIST_BLUETOOTH && candidate==o->local_id && proved &&
        !*refreshed && !o->requests && !o->delivered && !poll(&control,1,0) &&
        cp_broker_reprove_refresh(b,r->serial,candidate,r->remote,prior)) {
        *refreshed=true;
        report("refreshed");
    }
    gr86_route_notice(r,&notice,candidate);
    return result!=CP_LIST_ERROR;
}

bool gr86_projection_run(gr86_route *r,const sigset_t *mask,const volatile sig_atomic_t *stop)
{
    live_wifi_observer observer={0};
    bool ok=false,refreshed=false;
    int listener=-1;
    struct pollfd control=r->input;
    if (!r->matched || !r->attached || control.fd<0) goto done;
    /* Give a newer queued control or broker notice to the outer observer. */
    struct pollfd pending[2]={control,{.fd=r->broker->fd,.events=POLLIN}};
    int n=poll(pending,2,0);
    if (n>0) return true;
    if (n<0 || !cp_broker_matches_link(r->broker,r->serial,r->candidate,r->remote)) goto done;
    if (!live_wifi_observer_attach(&observer,r->broker,r->candidate) ||
        !live_wifi_observer_ack(&observer)) goto done;
    report("subscribed");
    listener=live_wifi_credential_listen();
    if (listener<0) goto done;
    report("listening");

    /* Use the bench's selection budget. After a completed exchange remain
     * subscribed for repeated requests and the stock removal notification. */
    uint64_t started=now_ms();
    if (!started || started>UINT64_MAX-160000) goto done;
    uint64_t deadline=started+160000;
    while (!*stop && r->matched) {
        struct pollfd p[2]={r->input,{.fd=r->broker->fd,.events=POLLIN}};
        struct timespec wait={0};
        if (!observer.delivered && !observer.requests) {
            uint64_t now=now_ms();
            if (!now || now>=deadline) goto done;
            wait.tv_sec=(time_t)((deadline-now)/1000);
            wait.tv_nsec=(long)((deadline-now)%1000)*1000000;
        }
        /* Drain both queues before requesting approval, including a second
         * 5702 already waiting behind the first. Withdrawal takes priority. */
        int n=ppoll(p,2,observer.delivered?NULL:&wait,mask);
        if (n<0 && errno==EINTR) continue;
        if (n<0) goto done;
        if (p[0].revents) {
            gr86_route_read(r,p[0].revents);
            continue;
        }
        if (p[1].revents) {
            if (p[1].revents!=POLLIN || !service_event(r,&observer,&refreshed)) goto done;
            continue;
        }
        if (!observer.requests || observer.delivered) goto done;
        /* The exchange also monitors the telephone socket and the broker.
         * Allow SIGTERM to interrupt its bounded waits. The nonzero AP
         * generation comes from the host, never the guest list generation. */
        sigset_t blocked;
        if (sigprocmask(SIG_SETMASK,mask,&blocked)) goto done;
        bool sent=!*stop && live_wifi_credential_exchange(&observer,listener,
            r->input.fd,r->remote,0,deadline);
        if (sigprocmask(SIG_SETMASK,&blocked,NULL)) goto done;
        if (!observer.delivered) continue; /* a newer broker event won */
        close(listener);
        listener=-1;
        if (sent) report("queued");
        else if (!*stop) {
            /* Withdrawal may have interrupted the host wait. Retire a
             * failed exchange otherwise, including its readiness marker. */
            control=r->input;
            if (poll(&control,1,0)!=1) goto done;
            gr86_route_read(r,control.revents);
            if (r->matched) goto done;
        }
    }
    if (!r->matched) report("withdrawn");
    ok=true;
done:
    if (listener>=0) close(listener);
    live_wifi_observer_close(&observer);
    if (!ok) report("failed");
    return ok;
}
