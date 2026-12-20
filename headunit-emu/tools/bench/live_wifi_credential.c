#define _GNU_SOURCE
#include "live_wifi_credential.h"
#include "wifi.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

extern int iAP2ServiceSendMessageToDevice(void *,const uint8_t *,uint32_t,uint32_t);

enum { CREDENTIAL_PORT=7083, REQUEST_BYTES=34, RESPONSE_BYTES=46,
       ACK_BYTES=27, RESPONSE_MAX=46+32+63 };

static void clear_bytes(void *ptr,size_t n)
{
    volatile uint8_t *bytes=ptr;
    while (n--) *bytes++=0;
}

static uint64_t monotonic_ms(void)
{
    struct timespec now={0};
    if (clock_gettime(CLOCK_MONOTONIC,&now)) return 0;
    return (uint64_t)now.tv_sec*1000+(uint64_t)now.tv_nsec/1000000;
}

static bool transfer(int fd,uint8_t *bytes,size_t length,bool sending,
                     uint64_t deadline)
{
    size_t done=0;
    while (done<length) {
        uint64_t now=monotonic_ms();
        if (!now || now>=deadline) return false;
        struct pollfd ready={fd,sending?POLLOUT:POLLIN,0};
        if (poll(&ready,1,(int)(deadline-now))!=1 ||
            ready.revents!=(sending?POLLOUT:POLLIN))
            return false;
        ssize_t count=sending ? send(fd,bytes+done,length-done,MSG_NOSIGNAL) :
                                recv(fd,bytes+done,length-done,0);
        if (count<=0) return false;
        done+=(size_t)count;
    }
    return true;
}

int live_wifi_credential_listen(void)
{
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    if (fd<0) return -1;
    struct sockaddr_in address={.sin_family=AF_INET,
                                .sin_port=htons(CREDENTIAL_PORT)};
    if (inet_pton(AF_INET,"192.0.2.1",&address.sin_addr)!=1 ||
        bind(fd,(struct sockaddr *)&address,sizeof address) || listen(fd,1)) {
        close(fd); return -1;
    }
    puts("GR86 selected 5702 credential listener ready=1");
    return fd;
}

static bool selected(const live_wifi_observer *observer)
{
    if (!observer || !observer->broker || !observer->device ||
        !observer->acknowledged || observer->requests!=1 ||
        !observer->broker->connected || observer->broker->pending ||
        observer->broker->route!=observer->local_id) return false;
    struct pollfd pending={observer->broker->fd,POLLIN,0};
    return poll(&pending,1,0)==0;
}

static bool drain_selected(live_wifi_observer *observer,int control)
{
    if (!observer || !observer->broker || !observer->broker->connected ||
        observer->broker->pending || observer->broker->route!=observer->local_id)
        return false;
    if (control>=0) {
        struct pollfd pending={control,POLLIN,0};
        if (poll(&pending,1,0)!=0) return false;
    }
    for (unsigned n=0;n<16;n++) {
        struct pollfd pending={observer->broker->fd,POLLIN,0};
        int available=poll(&pending,1,0);
        if (available<0) return false;
        if (!available) return selected(observer);
        if (pending.revents!=POLLIN) return false;
        uint32_t tag=0;
        if (recv(observer->broker->fd,&tag,sizeof tag,MSG_PEEK|MSG_DONTWAIT)!=sizeof tag ||
            tag!=3 || !live_wifi_observer_event(observer)) return false;
    }
    return false;
}

static bool valid_response(const uint8_t *response,uint32_t selected_id,
                           const uint8_t peer[6],const uint8_t nonce[16],
                           uint64_t expected_generation,uint64_t *generation)
{
    uint32_t reply_id=0;
    uint64_t reply_generation=0;
    memcpy(&reply_id,response+8,4);
    memcpy(&reply_generation,response+18,8);
    if (memcmp(response,"G86W",4) || response[4]!=1 || response[5]!=2 ||
        response[6]!=0 || !response[7] || response[7]>196 ||
        reply_id!=selected_id || memcmp(response+12,peer,6) ||
        !reply_generation ||
        (expected_generation && reply_generation!=expected_generation) ||
        memcmp(response+26,nonce,16) || !response[42] || response[42]>32 ||
        response[43]<8 || response[43]>63 || response[44] || response[45])
        return false;
    *generation=reply_generation;
    return true;
}

bool live_wifi_credential_guard_fixture(void)
{
    uint8_t header[RESPONSE_BYTES]={0},peer[6]={2,0,0,0,0,42},nonce[16]={1};
    uint32_t local_id=7;
    uint64_t generation=3,seen=0;
    memcpy(header,"G86W",4); header[4]=1; header[5]=2;
    header[7]=6; memcpy(header+8,&local_id,4);
    memcpy(header+12,peer,6); memcpy(header+18,&generation,8);
    memcpy(header+26,nonce,16); header[42]=4; header[43]=8;
    bool ok=valid_response(header,local_id,peer,nonce,3,&seen) && seen==3;
    ok=ok && !valid_response(header,local_id+1,peer,nonce,3,&seen);
    nonce[0]^=1;
    ok=ok && !valid_response(header,local_id,peer,nonce,3,&seen);
    nonce[0]^=1;
    ok=ok && !valid_response(header,local_id,peer,nonce,4,&seen);
    header[6]=1;
    ok=ok && !valid_response(header,local_id,peer,nonce,3,&seen);
    clear_bytes(header,sizeof header);
    clear_bytes(nonce,sizeof nonce);
    puts(ok ? "GR86 credential response guards wrong_id=0 wrong_nonce=0 wrong_generation=0 bad_status=0" :
              "GR86 credential response guard failure");
    return ok;
}

bool live_wifi_credential_exchange(live_wifi_observer *observer,int listener,
                                   int control,const uint8_t peer[6],
                                   uint64_t expected_generation,uint64_t route_deadline)
{
    if (listener<0 || !peer || !observer || observer->delivered ||
        !selected(observer)) return false;
    observer->delivered=true; /* A failure consumes this callback and attempt. */
    uint8_t nonce[16]={0},request[REQUEST_BYTES]={0};
    uint8_t response[RESPONSE_MAX]={0},ack[ACK_BYTES]={0};
    uint8_t frame[CP_WIFI_FRAME_MAX]={0};
    cp_wifi_ap ap={0};
    size_t frame_length=0;
    int source=-1,client=-1;
    bool ok=false;
    int stage=0;
    uint64_t deadline=0;
    uint64_t started=monotonic_ms();
    if (!started || started>UINT64_MAX-90000) goto done;
    uint64_t accept_deadline=started+90000;
    if (route_deadline) {
        if (route_deadline<=started+12000) goto done;
        if (accept_deadline>route_deadline-12000)
            accept_deadline=route_deadline-12000;
    }
    source=open("/dev/urandom",O_RDONLY|O_CLOEXEC);
    if (source<0 || read(source,nonce,sizeof nonce)!=sizeof nonce) goto done;
    stage=1;
    close(source); source=-1;
    /* A real 5702 can precede AP startup by tens of seconds. Continue to
     * consume same-device retries while waiting, but abort on detach or any
     * unrecognized broker event. The host must still prove AA05/current AP. */
    for (;;) {
        if (!drain_selected(observer,control)) goto done;
        uint64_t now=monotonic_ms();
        if (!now || now>=accept_deadline) goto done;
        struct pollfd incoming[3]={{listener,POLLIN,0},
                                   {observer->broker->fd,POLLIN,0},
                                   {control,POLLIN,0}};
        nfds_t count=control>=0?3:2;
        int polled=poll(incoming,count,(int)(accept_deadline-now));
        if (polled<0) goto done;
        if (polled && incoming[0].revents==POLLIN) break;
        if (polled && !drain_selected(observer,control)) goto done;
    }
    client=accept4(listener,NULL,NULL,SOCK_CLOEXEC);
    if (client<0) goto done;
    uint64_t now=monotonic_ms();
    if (!now || now>UINT64_MAX-12000) goto done;
    deadline=now+12000;
    if (route_deadline && deadline>route_deadline) deadline=route_deadline;
    stage=2;
    memcpy(request,"G86W",4); request[4]=1; request[5]=1;
    memcpy(request+8,&observer->local_id,4);
    memcpy(request+12,peer,6);
    memcpy(request+18,nonce,16);
    if (!transfer(client,request,sizeof request,true,deadline) ||
        !transfer(client,response,RESPONSE_BYTES,false,deadline)) goto done;
    stage=3;
    uint64_t generation=0;
    uint8_t name_length=response[42],key_length=response[43];
    if (!valid_response(response,observer->local_id,peer,nonce,
                        expected_generation,&generation) ||
        !transfer(client,response+RESPONSE_BYTES,name_length+key_length,false,deadline))
        goto done;
    stage=4;
    ap.generation=generation; ap.channel=response[7];
    memcpy(ap.ssid,response+RESPONSE_BYTES,name_length);
    memcpy(ap.passphrase,response+RESPONSE_BYTES+name_length,key_length);
    if (!drain_selected(observer,control) ||
        !cp_wifi_encode_ap(&ap,frame,sizeof frame,&frame_length)) goto done;
    stage=5;
    /* The stock local sender's zero result says only the broker queued 5703.
     * It is not evidence that the phone accepted Wi-Fi or CarPlay. */
    if (iAP2ServiceSendMessageToDevice(observer->device,frame,(uint32_t)frame_length,0))
        goto done;
    stage=6;
    ok=true;
done:
    if (client>=0) {
        memcpy(ack,"G86W",4); ack[4]=1; ack[5]=3; ack[6]=ok?0:1;
        memcpy(ack+7,&observer->local_id,4);
        memcpy(ack+11,nonce,16);
        if (deadline) (void)transfer(client,ack,sizeof ack,true,deadline);
        close(client);
    }
    if (source>=0) close(source);
    clear_bytes(&ap,sizeof ap);
    clear_bytes(frame,sizeof frame);
    clear_bytes(response,sizeof response);
    clear_bytes(request,sizeof request);
    clear_bytes(nonce,sizeof nonce);
    clear_bytes(ack,sizeof ack);
    printf("GR86 selected 5702 local 5703 queued=%d stage=%d\n",ok,stage);
    return ok;
}
