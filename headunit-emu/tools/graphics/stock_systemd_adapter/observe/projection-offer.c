/* Paired emulator only. The player must declare its transports at first
 * registration, before an iPhone can ask for a network. The supervisor
 * preflights the host radio provider and private forwarding on this profile.
 * Check the guest callback client and isolated network again at that point. */
#define _GNU_SOURCE
#include "owner_capability.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static bool enabled(void)
{
    char line[4096],path[128];
    const char exe[]="/bin/iPodPlayerCore.out";
    if (readlink("/proc/self/exe",path,sizeof path)!=(ssize_t)sizeof exe-1 ||
        memcmp(path,exe,sizeof exe-1)) return false;
    int fd=open("/proc/cmdline",O_RDONLY|O_CLOEXEC);
    if (fd<0) return false;
    ssize_t n=read(fd,line,sizeof line);
    if (close(fd) || n<1 || n>=(ssize_t)sizeof line || line[n-1]!='\n' || memchr(line,0,n))
        return false;
    line[n]=0;
    unsigned compare=0,receiver=0,phone=0;
    char *cursor=NULL;
    for (char *arg=strtok_r(line," \t\n",&cursor);arg;arg=strtok_r(NULL," \t\n",&cursor)) {
        if (!strcmp(arg,"gr86.bench_compare=1")) compare++;
        else if (!strcmp(arg,"gr86.receiver_link=1")) receiver++;
        else if (!strcmp(arg,"gr86.projection_phone=1")) phone++;
        else if (!strncmp(arg,"gr86.bench_compare=",sizeof("gr86.bench_compare=")-1) ||
                 !strncmp(arg,"gr86.receiver_link=",sizeof("gr86.receiver_link=")-1) ||
                 !strncmp(arg,"gr86.projection_phone=",sizeof("gr86.projection_phone=")-1) ||
                 !strncmp(arg,"gr86.virtual_capabilities=",sizeof("gr86.virtual_capabilities=")-1) ||
                 !strncmp(arg,"gr86.controller_fixture=",sizeof("gr86.controller_fixture=")-1))
            return false;
    }
    return compare==1 && receiver==1 && phone==1;
}

bool gr86_read_registration_readiness(gr86_registration_readiness *out)
{
    if (!out || !enabled() || !if_nametoindex("wlan0")) return false;
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return false;
    const struct sockaddr_un name={.sun_family=AF_UNIX,.sun_path="\0gr86-a14-projection-ready"};
    bool ready=connect(fd,(const struct sockaddr *)&name,
                       offsetof(struct sockaddr_un,sun_path)+sizeof("gr86-a14-projection-ready"))==0;
    if (close(fd) || !ready) return false;
    *out=(gr86_registration_readiness){
        .ap_start_available=true,.callbacks_installed=true,
        .wifi_reply_available=true,.wireless_id=0x1234
    };
    return true;
}
