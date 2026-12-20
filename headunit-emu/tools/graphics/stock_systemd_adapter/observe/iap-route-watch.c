/* Single-threaded, event-driven observer of the emulator's virtual phone.
 * Never select an existing entry retrospectively. If the service queued a
 * list before we could reserve its next generation, report "late". */
#define _GNU_SOURCE
#include "iap-route.h"
#include "iap-route-watch.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void release(gr86_route *r,const char *reason)
{
    if (r->serial) cp_broker_cancel_link(r->broker,r->serial);
    r->serial=0;
    r->candidate=0;
    r->submitted=r->matched=false;
    r->draining=r->waiting_withdraw=r->waiting_broker=false;
    memset(r->remote,0,sizeof r->remote);
    if (reason) r->report(reason);
}

void gr86_route_close(gr86_route *r)
{
    release(r,NULL);
    if (r->input.fd>=0) close(r->input.fd);
    r->input.fd=-1;
}

static void retire(gr86_route *r,const char *reason)
{
    gr86_route_close(r);
    r->report(reason);
}

void gr86_route_open(gr86_route *r,cp_broker *broker,void (*report)(const char *))
{
    *r=(gr86_route){.broker=broker,.report=report,.input={.fd=-1,.events=POLLIN|POLLRDHUP}};
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    r->input.fd=fd;
    if (fd<0 || bind(fd,(const struct sockaddr *)&gr86_local,GR86_NAME_LEN)
        || listen(fd,1)) retire(r,"unknown");
    else r->report("ready");
}

static bool from_telephone(int fd)
{
    struct ucred peer={0};
    socklen_t size=sizeof peer;
    if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size) || size!=sizeof peer ||
        peer.pid<=1) return false;
    char path[64],exe[128];
    const char expected[]="/usr/bin/proc_tel";
    snprintf(path,sizeof path,"/proc/%d/exe",peer.pid);
    return readlink(path,exe,sizeof exe)==(ssize_t)(sizeof expected-1) &&
        !memcmp(exe,expected,sizeof expected-1);
}

static void lifetime(const gr86_route *r,const char *state)
{
    if (r->lifetime_fd>0)
        dprintf(r->lifetime_fd,"GR86_IAP_LIFETIME ordinal=%" PRIu64 " state=%s\n",
                r->ordinal,state);
}

/* Both the client and the projection loop dispatch through this observer.
 * The last withdrawal can race a queued ADD or a new broker record even
 * after an idle broker snapshot. Never announce an idle gap between them. */
static void check_drain(gr86_route *r)
{
    if (!r->draining || r->waiting_withdraw || r->waiting_broker) return;
    cp_broker *b=r->broker;
    if (!r->attached || r->input.fd<0 || !b->connected || b->fd<0 ||
        b->route || b->pending || b->expected_generation) {
        retire(r,"lost");
        return;
    }
    struct pollfd p[2]={r->input,{.fd=b->fd,.events=POLLIN|POLLRDHUP}};
    int pending=poll(p,2,0);
    if (pending<0) { retire(r,"unknown"); return; }
    if (pending) return;
    r->draining=false;
    lifetime(r,"drained");
}

static void check(gr86_route *r)
{
    if (!r->serial || !r->submitted || !r->candidate || r->matched) return;
    /* A pending withdrawal, peer close, or list refresh wins. Check again
     * after the event instead of waiting for a timer or a UI label. */
    struct pollfd p={.fd=r->input.fd,.events=POLLIN|POLLRDHUP};
    if (poll(&p,1,0) || !cp_broker_matches_link(r->broker,r->serial,r->candidate,r->remote))
        return;
    if (r->ordinal==UINT64_MAX) { retire(r,"unknown"); return; }
    r->matched=true;
    r->ordinal++;
    r->report("matched");
    lifetime(r,"matched");
}

static void consume(gr86_route *r,const struct gr86_offer *p)
{
    static const uint8_t blank[6]={0};
    if (!p->number) { retire(r,"unknown"); return; }
    if (p->action==GR86_ADD) {
        if (r->serial || p->number<=r->broker->last_connection) {
            retire(r,"ignored");
            return;
        }
        if (r->draining ||
            !cp_broker_expect_link(r->broker,p->number,p->local,p->remote)) {
            retire(r,"late");
            return;
        }
        r->serial=p->number;
        memcpy(r->remote,p->remote,sizeof r->remote);
        r->report("offered");
        return;
    }
    if ((p->action!=GR86_WITHDRAW && p->action!=GR86_SUBMITTED) ||
        memcmp(p->local,blank,6) || memcmp(p->remote,blank,6)) {
        retire(r,"unknown");
        return;
    }
    if (r->waiting_withdraw) {
        if (p->action!=GR86_WITHDRAW || p->number!=r->broker->last_connection) {
            retire(r,"unknown");
            return;
        }
        r->waiting_withdraw=false;
        r->report("withdrawn");
        check_drain(r);
        return;
    }
    if (r->draining) { retire(r,"unknown"); return; }
    if (!r->serial) { r->report("ignored"); return; }
    if (p->number!=r->serial) { retire(r,"unknown"); return; }
    if (p->action==GR86_WITHDRAW) {
        /* An unobserved prior list could arrive after the next add.
         * No serial is carried on the stock list. A new reservation is
         * safe only after a matched add and a stock route clearance. */
        if (r->matched) {
            release(r,"withdrawn");
            r->draining=r->waiting_broker=true;
        }
        else retire(r,"withdrawn");
        return;
    }
    if (r->submitted) { retire(r,"unknown"); return; }
    r->submitted=true;
    r->report("submitted");
    check(r);
}

void gr86_route_read(gr86_route *r,short events)
{
    if (r->input.fd<0) return;
    if (events!=POLLIN) {
        retire(r,events&(POLLHUP|POLLRDHUP)?"lost":"unknown");
        return;
    }
    if (!r->attached) {
        int fd=accept4(r->input.fd,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
        if (fd<0 || !from_telephone(fd)) {
            if (fd>=0) close(fd);
            retire(r,"unknown");
            return;
        }
        close(r->input.fd);
        r->input.fd=fd;
        r->attached=true;
        r->report("attached");
        return;
    }
    struct gr86_offer packet;
    ssize_t n=recv(r->input.fd,&packet,sizeof packet,MSG_DONTWAIT|MSG_TRUNC);
    if (n!=(ssize_t)sizeof packet) { retire(r,"unknown"); return; }
    consume(r,&packet);
}

void gr86_route_notice(gr86_route *r,const cp_broker_notice *n,uint32_t candidate)
{
#ifdef GR86_IAP_TRANSPORT_COUNTS
    /* Both client loops end up here after dispatch. Observe the stock list
     * even if Bluetooth is already draining. Never output an identifier. */
    if (r->lifetime_fd>0 && (n->kind==CP_NOTICE_LIST || n->kind==CP_NOTICE_DETACH)) {
        const gr86_iap_transport_counts *totals=&r->broker->transport;
        struct timespec now;
        if (!clock_gettime(CLOCK_BOOTTIME,&now))
            dprintf(r->lifetime_fd,"GR86_IAP_TRANSPORT t=%ld adds=%" PRIu64
                    " removals=%" PRIu64 " ambiguous=%" PRIu64 "\n",
                    (long)now.tv_sec,totals->adds,totals->removals,totals->ambiguous);
    }
#endif
    if (r->draining) {
        /* A replacement list during teardown has no telephone serial.
         * Even an ambiguous list sets selected=false. Never reuse it. */
        if (n->kind==CP_NOTICE_UNKNOWN || n->kind==CP_NOTICE_GONE ||
            (n->kind==CP_NOTICE_LIST && !n->empty_list)) {
            retire(r,"lost");
            return;
        }
        r->waiting_broker=n->selected || !n->drained;
        check_drain(r);
        return;
    }
    if (!r->serial) return;
    /* The stock service can deliver removal before proc_tel withdraws.
     * Drop selection immediately, retaining only the broker's serial
     * high-water mark to correlate the outstanding withdrawal. */
    if (r->matched && r->broker->last_connection==r->serial &&
        n->cleared && !n->selected && (n->kind==CP_NOTICE_DETACH || n->empty_list)) {
        release(r,NULL);
        r->draining=r->waiting_withdraw=true;
        r->waiting_broker=!n->drained;
        return;
    }
    /* The first add can produce a list followed by DeviceState records.
     * Wait for the normal client to publish its single, drained entry. A
     * second list, even with the same recycled route, requires fresh proof. */
    if (n->kind==CP_NOTICE_GONE || n->kind==CP_NOTICE_UNKNOWN || n->cleared ||
        r->broker->expected_generation==0 || r->broker->last_connection!=r->serial) {
        retire(r,"lost");
        return;
    }
    if (candidate) r->candidate=candidate;
    if (n->drained) check(r);
}
