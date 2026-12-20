/* Emulator-only AAAM lifecycle observer. The stock call always receives
 * the original arguments. Nothing here waits for an observer, alters a
 * registration or touches a data channel. AAAM serializes these events on
 * its device queue. No endpoint, device number or payload is logged. */
#define _GNU_SOURCE
#include "iap-route.h"
#include "telephone.h"
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>

static int endpoint=-1;

static void retire(void)
{
    if (endpoint>=0) close(endpoint);
    endpoint=-1;
}

static bool attach(void)
{
    struct ucred peer={0};
    socklen_t n=sizeof peer;
    endpoint=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    /* The guest has one privileged observer. No fallback to another
     * user, a network socket, a file or a different process after loss. */
    if (endpoint<0 || connect(endpoint,(const struct sockaddr *)&gr86_local,GR86_NAME_LEN)
        || getsockopt(endpoint,SOL_SOCKET,SO_PEERCRED,&peer,&n)
        || n!=sizeof peer || peer.pid<=1 || peer.uid!=0) {
        retire();
        return false;
    }
    return true;
}

static bool publish(const struct gr86_offer *packet)
{
    if (endpoint>=0 && send(endpoint,packet,sizeof *packet,MSG_NOSIGNAL|MSG_DONTWAIT)
        ==(ssize_t)sizeof *packet) return true;
    retire();
    return false;
}

static bool announce(void *unused,uint64_t number,const uint8_t *local,const uint8_t *remote)
{
    (void)unused;
    struct gr86_offer packet={.number=number,.action=local?GR86_ADD:GR86_WITHDRAW};
    if (local) {
        if (endpoint<0 && !attach()) return false;
        memcpy(packet.local,local,sizeof packet.local);
        memcpy(packet.remote,remote,sizeof packet.remote);
    }
    return publish(&packet);
}

typedef int (*detection_fn)(uint16_t,unsigned,unsigned,const uint8_t *,
                            const uint8_t *,const void *,const void *);

__attribute__((visibility("default")))
int Aaam_iap_DeviceDetection(uint16_t type,unsigned app,unsigned event,
    const uint8_t *remote,const uint8_t *local,const void *x,const void *y)
{
    static cp_telephone source={.notify=announce};
    int before=errno;
    detection_fn stock=(detection_fn)dlsym(RTLD_NEXT,"Aaam_iap_DeviceDetection");
    if (!stock || stock==Aaam_iap_DeviceDetection) return 1;
    uint64_t number=cp_telephone_observe(&source,type,app,event,remote,local);
    errno=before;
    int result=stock(type,app,event,remote,local,x,y);
    int after=errno;
    if (number && source.live && source.serial==number) {
        if (result) cp_telephone_cancel(&source,number);
        else if (!publish(&(struct gr86_offer){.number=number,.action=GR86_SUBMITTED})) {
            source.live=false;
            source.blocked=true;
        }
    }
    errno=after;
    return result;
}
