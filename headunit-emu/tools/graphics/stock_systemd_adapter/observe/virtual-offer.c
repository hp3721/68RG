/* Test provider for the virtual phone's single registration query. This
 * fixture represents the available platform in a serializer test. Its
 * booleans are inputs to that test, never evidence of an AP, registered
 * callbacks or a working sender. Do not link into any phone or car build. */
#define _GNU_SOURCE
#include "owner_capability.h"
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static bool private_query(char *text)
{
    unsigned bench=0,capabilities=0;
    char *cursor=NULL;
    for (char *arg=strtok_r(text," \t\n",&cursor);arg;arg=strtok_r(NULL," \t\n",&cursor)) {
        if (!strcmp(arg,"gr86.bench_compare=1")) bench++;
        else if (!strcmp(arg,"gr86.virtual_capabilities=1")) capabilities++;
        else if (!strncmp(arg,"gr86.bench_compare=",sizeof("gr86.bench_compare=")-1) ||
                 !strncmp(arg,"gr86.virtual_capabilities=",sizeof("gr86.virtual_capabilities=")-1) ||
                 !strncmp(arg,"gr86.controller_fixture=",sizeof("gr86.controller_fixture=")-1))
            return false;
    }
    return bench==1 && capabilities==1;
}

bool gr86_read_registration_readiness(gr86_registration_readiness *out)
{
    char path[128],line[4096];
    const char exe[]="/bin/iPodPlayerCore.out";
    if (!out || readlink("/proc/self/exe",path,sizeof path)!=(ssize_t)(sizeof exe-1)
        || memcmp(path,exe,sizeof exe-1)) return false;
    int fd=open("/proc/cmdline",O_RDONLY|O_CLOEXEC);
    if (fd<0) return false;
    ssize_t n=read(fd,line,sizeof line);
    int rc=close(fd);
    if (rc || n<1 || n>=(ssize_t)sizeof line || line[n-1]!='\n' ||
        memchr(line,0,n)) return false;
    line[n]=0;
    if (!private_query(line)) return false;

    /* Same private component number as the A14 wire fixture. The normal
     * owner checks for ID collisions, USB and duplicate components. */
    *out=(gr86_registration_readiness){
        .wireless_id=0x1234,.ap_start_available=true,
        .callbacks_installed=true,.wifi_reply_available=true
    };
    return true;
}
