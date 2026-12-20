/* A14 diagnostic subscriber only: receive 5702, never send 5703. */
#include "live_wifi_observer.h"
#include "identification.h"
#include <stddef.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef int (*handler)(void *,const void *,void *);
typedef struct {
    unsigned char reserved[0x108];
    void *context,*unused;
    const void *identification;
    handler *application,*stack;
    void *extensions[3];
} device_options;
_Static_assert(offsetof(device_options,context)==0x108 &&
               offsetof(device_options,application)==0x120 &&
               sizeof(device_options)==0x148,"A14 selected-device callback ABI");

extern void *iAP2ServiceInitDeviceStructure(void *,uint32_t,const device_options *);
extern int iAP2ServiceInitDeviceConnection(void *,void *,const device_options *);
extern int iAP2ServiceDeInitDeviceStructure(void *,void *);
extern int iAP2ServiceHandleEvents(void *);
extern int iAP2ParseDeviceMessage(void *,const unsigned char *,unsigned);

static int request_wifi(void *device,const void *parameter,void *context)
{
    live_wifi_observer *observer=context;
    (void)parameter;
    if (!observer || device!=observer->device || !observer->broker ||
        !observer->acknowledged || !observer->broker->connected ||
        observer->broker->route!=observer->local_id || observer->broker->pending)
        return -1;
    /* The real iPhone requested 5702 twice before any AP reply. One owner
     * keeps one credential release; subsequent requests stay on the same
     * selected session and do not trigger a second host claim. */
    if (observer->requests) {
        if (observer->repeats<~0u) observer->repeats++;
        puts("GR86 passive stock 5702 repeat coalesced=1");
        return 0;
    }
    if (observer->delivered) return -1;
    observer->requests++;
    puts("GR86 passive stock 5702 callback observed=1");
    return 0;
}

bool live_wifi_observer_attach(live_wifi_observer *observer,cp_broker *broker,
                               uint32_t local_id)
{
    if (!observer || observer->device || !broker || !broker->connected ||
        !broker->ctx || broker->fd<0 || !local_id || broker->route!=local_id ||
        broker->pending) return false;
    handler application[45]={[43]=request_wifi},stack[6]={0};
    uint64_t identification[0x140/8]={0};
    device_options options={.context=observer,.identification=identification,
                            .application=application,.stack=stack};
    observer->broker=broker;
    observer->local_id=local_id;
    observer->device=iAP2ServiceInitDeviceStructure(broker->ctx,local_id,&options);
    if (!observer->device) goto failed;
    /* One receive-only ID. In particular, outbound 5703 is absent. */
    const uint16_t received[]={0x5702};
    cp_accessory subscription={0};
    cp_id_field rx={received,sizeof received};
    memcpy(subscription.preceding+0x40,&rx,sizeof rx);
    const device_options subscribe={.identification=&subscription};
    if (iAP2ServiceInitDeviceConnection(broker->ctx,observer->device,&subscribe))
        goto failed;
    puts("GR86 passive stock 5702 subscription queued=1 outbound_5703=0");
    return true;
failed:
    live_wifi_observer_close(observer);
    return false;
}

bool live_wifi_observer_event(live_wifi_observer *observer)
{
    if (!observer || !observer->acknowledged || !observer->device || !observer->broker ||
        !observer->broker->connected || observer->broker->fd<0) return false;
    uint32_t header[5]={0};
    ssize_t size=recv(observer->broker->fd,header,sizeof header,
                      MSG_PEEK|MSG_TRUNC|MSG_DONTWAIT);
    if (size<20 || size>0x10400 || header[0]!=3 || header[1]!=observer->local_id ||
        header[2]!=(uint32_t)size) return false;
    unsigned before_requests=observer->requests;
    unsigned before_repeats=observer->repeats;
    int handled=iAP2ServiceHandleEvents(observer->broker->ctx);
    bool wifi_callback=observer->requests>before_requests ||
                       observer->repeats>before_repeats;
    /* The selected 5702 callback is the authoritative dispatch witness.
     * A14 can report a different positive/zero service result for a data
     * event than the outer broker packet length. Still reject parse errors
     * and events that neither consumed the frame nor reached our callback. */
    printf("GR86 passive event frame=%zd handled=%d wifi_callback=%d\n",
           size,handled,wifi_callback);
    return handled>=0 && (handled==size || wifi_callback);
}

bool live_wifi_observer_ack(live_wifi_observer *observer)
{
    if (!observer || observer->acknowledged || !observer->device ||
        !observer->broker || !observer->broker->connected ||
        observer->broker->route!=observer->local_id || observer->broker->pending)
        return false;
    struct pollfd event={observer->broker->fd,POLLIN,0};
    if (poll(&event,1,4000)!=1 || event.revents!=POLLIN) return false;
    uint32_t header[4]={0};
    ssize_t size=recv(observer->broker->fd,header,sizeof header,
                      MSG_PEEK|MSG_TRUNC|MSG_DONTWAIT);
    printf("GR86 passive broker connect response size=%zd selected=%d length_word=%u status=%u\n",
           size,header[1]==observer->local_id,header[2],header[3]);
    if (size!=16 || header[0]!=6 || header[1]!=observer->local_id ||
        header[2]!=0 || header[3]!=0 ||
        iAP2ServiceHandleEvents(observer->broker->ctx)!=size ||
        observer->broker->route!=observer->local_id || observer->broker->pending)
        return false;
    observer->acknowledged=true;
    puts("GR86 passive stock 5702 subscription acknowledged=1");
    return true;
}

void live_wifi_observer_close(live_wifi_observer *observer)
{
    if (!observer) return;
    if (observer->device && observer->broker && observer->broker->ctx &&
        observer->broker->connected)
        (void)iAP2ServiceDeInitDeviceStructure(observer->broker->ctx,observer->device);
    *observer=(live_wifi_observer){0};
}

bool live_wifi_observer_fixture_request(live_wifi_observer *observer,bool selected)
{
    if (!getenv("GR86_MERGED_PEER_FIXTURE") || !observer ||
        !observer->acknowledged || !observer->device || !observer->broker)
        return false;
    const unsigned char request[]={'@','@',0,6,0x57,0x02};
    unsigned before=observer->requests;
    int parsed=iAP2ParseDeviceMessage(observer->device,request,sizeof request);
    bool accepted=observer->requests==before+1;
    printf("GR86 passive synthetic 5702 selected=%d accepted=%d parse=%d\n",
           selected,accepted,parsed);
    return accepted==selected;
}

bool live_wifi_observer_fixture_repeat(live_wifi_observer *observer)
{
    if (!getenv("GR86_MERGED_PEER_FIXTURE") || !observer ||
        !observer->acknowledged || !observer->device || observer->requests!=1)
        return false;
    const unsigned char request[]={'@','@',0,6,0x57,0x02};
    unsigned before=observer->repeats;
    int parsed=iAP2ParseDeviceMessage(observer->device,request,sizeof request);
    bool coalesced=parsed==0 && observer->requests==1 &&
                   observer->repeats==before+1;
    printf("GR86 passive synthetic 5702 repeat coalesced=%d\n",coalesced);
    return coalesced;
}

bool live_wifi_observer_guard_fixture(void)
{
    if (!getenv("GR86_MERGED_PEER_FIXTURE")) return false;
    int pair[2]={-1,-1};
    if (socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)) return false;
    cp_broker broker={.fd=pair[0],.connected=true,.route=42};
    live_wifi_observer observer={.broker=&broker,.device=(void *)1,.local_id=42};
    const uint32_t wrong_id[]={6,43,0,0};
    bool rejected=send(pair[1],wrong_id,sizeof wrong_id,0)==sizeof wrong_id &&
                  !live_wifi_observer_ack(&observer);
    close(pair[0]); close(pair[1]);
    if (!rejected || socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair))
        return false;
    broker.fd=pair[0];
    const uint32_t bad_status[]={6,42,0,1};
    rejected=send(pair[1],bad_status,sizeof bad_status,0)==sizeof bad_status &&
             !live_wifi_observer_ack(&observer);
    close(pair[0]); close(pair[1]);
    observer.acknowledged=true;
    if (!rejected || live_wifi_observer_ack(&observer)) return false;
    puts("GR86 passive connect response wrong_id=0 nonzero_status=0 duplicate=0");
    return true;
}
