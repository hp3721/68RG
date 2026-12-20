/* Isolated Linux guest diagnostics only. The device model uses deterministic
 * dummy bytes and has no private key, radio or network connection. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <poll.h>
#include <termios.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <linux/i2c-dev.h>
#include <linux/magic.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

enum { MISSING, OFFLINE, VERSION, SELFTEST, CERTIFICATE, SIGNATURE, PAIR };
static int phase,bus=-1,selected=-1;
static size_t certificate_cursor;
static int pair_serial=-1;
static uint8_t pair_certificate[1920],pair_signature[128];
static unsigned pair_certificate_length,pair_signature_length,pair_signatures;

static int pair_collect(void *target,size_t length)
{
    uint8_t *out=target;
    while (length) {
        struct pollfd ready={pair_serial,POLLIN,0};
        if (poll(&ready,1,10000)!=1 || !(ready.revents&POLLIN)) return 0;
        ssize_t n=syscall(SYS_read,pair_serial,out,length);
        if (n<=0) return 0;
        out+=n;
        length-=(size_t)n;
    }
    return 1;
}

static int pair_request(char operation,const uint8_t *challenge)
{
    uint8_t request[21],header[2];
    unsigned length;
    request[0]=(uint8_t)operation;
    if (operation=='S') memcpy(request+1,challenge,20);
    size_t size=operation=='S'?sizeof request:1;
    if (syscall(SYS_write,pair_serial,request,size)!=(ssize_t)size ||
        !pair_collect(header,sizeof header)) return 0;
    length=(unsigned)header[0]*256u+header[1];
    if (operation=='C') {
        if (!length || length>sizeof pair_certificate ||
            !pair_collect(pair_certificate,length)) return 0;
        pair_certificate_length=length;
    } else {
        if (!length || length>sizeof pair_signature ||
            !pair_collect(pair_signature,length)) return 0;
        pair_signature_length=length;
        pair_signatures++;
    }
    return 1;
}
struct observation {
    unsigned opens,configured,reads,writes,rejected,selftests;
};
static struct observation *obs;
static const char path[]="/dev/i2c-1";

#ifdef GR86_PAIR_PRELOAD
__attribute__((constructor)) static void prepare_pair_preload(void)
{
    phase=PAIR;
    obs=mmap(NULL,sizeof *obs,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    if (obs==MAP_FAILED) _exit(126);
}
#endif

int open(const char *name,int flags,...)
{
    mode_t mode=0;
    if ((flags&O_CREAT) || (flags&O_TMPFILE)==O_TMPFILE) {
        va_list args;
        va_start(args,flags);
        mode=va_arg(args,mode_t);
        va_end(args);
    }
    if (strcmp(name,path)) return syscall(SYS_openat,AT_FDCWD,name,flags,mode);
#ifdef GR86_COMBINED_GUEST
    /* Presence-only guest marker for the combined pre-phone readiness gate.
     * It contains no certificate, challenge, signature or device bytes. */
    int marker=syscall(SYS_openat,AT_FDCWD,"/run/gr86-auth-device-open",
                       O_WRONLY|O_CREAT|O_CLOEXEC,0400);
    if (marker>=0) syscall(SYS_close,marker);
    fputs("GR86 combined auth-device open=1\n",stderr);
#endif
    obs->opens++;
    if (phase==MISSING) return syscall(SYS_openat,AT_FDCWD,path,flags,mode);
    if (bus!=-1) { errno=EBUSY; return -1; }
    selected=-1;
    certificate_cursor=0;
    pair_certificate_length=pair_signature_length=0;
    if (phase==PAIR) {
#if defined(GR86_PAIR_TCP) || defined(GR86_PAIR_TCP_TEST)
        if (pair_serial<0) {
            struct sockaddr_in endpoint={.sin_family=AF_INET,.sin_port=htons(19702)};
#ifdef GR86_IAP_DEVICE_LAN
            const char *host="192.0.2.12";
#elif defined(GR86_RECEIVER_DEVICE_LAN)
            const char *host="192.0.2.13";
            endpoint.sin_port=htons(19703);
#else
            const char *host="192.0.2.2";
#endif
            if (inet_pton(AF_INET,host,&endpoint.sin_addr)!=1) return -1;
            pair_serial=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
            if (pair_serial<0 || connect(pair_serial,(struct sockaddr *)&endpoint,sizeof endpoint)) {
                if (pair_serial>=0) syscall(SYS_close,pair_serial);
                pair_serial=-1;
                return -1;
            }
        }
#else
#if defined(GR86_PAIR_SOCKET_TEST) || defined(GR86_PAIR_PRELOAD)
        const char *serial_path="/dev/ttyS2";
#else
        const char *serial_path="/dev/ttyS1";
#endif
        if (pair_serial<0) {
            pair_serial=syscall(SYS_openat,AT_FDCWD,serial_path,O_RDWR|O_NOCTTY|O_CLOEXEC,0);
            struct termios config;
            if (pair_serial<0 || tcgetattr(pair_serial,&config)) return -1;
            cfmakeraw(&config);
            config.c_cflag|=CLOCAL|CREAD;
            if (cfsetspeed(&config,B115200) || tcsetattr(pair_serial,TCSAFLUSH,&config)) return -1;
        }
#endif
    }
    bus=syscall(SYS_memfd_create,"gr86-virtual-bus",1);
    return bus;
}

int close(int fd)
{
    if (fd==bus) {
        bus=-1;
        if (pair_serial>=0 && phase!=PAIR) {
            syscall(SYS_close,pair_serial);
            pair_serial=-1;
        }
    }
    return syscall(SYS_close,fd);
}

int ioctl(int fd,unsigned long op,...)
{
    if (fd==bus && fd>=0) {
        if (op!=I2C_SLAVE_FORCE) { obs->rejected++; errno=EINVAL; return -1; }
        obs->configured++;
        return 0;
    }
    va_list args;
    va_start(args,op);
    unsigned long arg=va_arg(args,unsigned long);
    va_end(args);
    return syscall(SYS_ioctl,fd,op,arg);
}

ssize_t write(int fd,const void *data,size_t n)
{
    if (fd!=bus || fd<0) return syscall(SYS_write,fd,data,n);
    const uint8_t *p=data;
    obs->writes++;
    if (phase==CERTIFICATE || phase==SIGNATURE)
        printf("GR86 accessory write count=%zu b0=%u b1=%u b2=%u\n",n,
               n>0?p[0]:0,n>1?p[1]:0,n>2?p[2]:0);
    selected=-1;
    if (phase==OFFLINE) { errno=ENXIO; return -1; }
    if (phase==PAIR && n==21 && p[0]==0x21) {
        if (!pair_request('S',p+1)) { obs->rejected++; errno=EIO; return -1; }
        return (ssize_t)n;
    }
    if (phase==PAIR && n==2 && p[0]==0x10 && p[1]==1) return 2;
    if (phase==SIGNATURE && n==21 && p[0]==0x21) {
        for (unsigned i=0;i<20;i++)
            if (p[i+1]!=(uint8_t)i) { obs->rejected++; errno=EINVAL; return -1; }
        return (ssize_t)n;
    }
    if (phase==SIGNATURE && n==2 && p[0]==0x10 && p[1]==1) return 2;
    if (n==1 && (p[0]<=3 || p[0]==5 ||
                 ((phase==SIGNATURE || phase==PAIR) && p[0]>=0x10 && p[0]<=0x12) ||
                 (phase==SELFTEST && p[0]==0x40) ||
                 ((phase==CERTIFICATE || phase==PAIR) && p[0]>=0x30 && p[0]<=0x35))) {
        selected=p[0];
        if (selected==0x31) certificate_cursor=0;
        if (phase==PAIR && selected==0x30 && !pair_request('C',NULL)) {
            obs->rejected++;
            errno=EIO;
            return -1;
        }
        return 1;
    }
    if (phase==SELFTEST && n==2 && p[0]==0x40 && p[1]==1) {
        obs->selftests++;
        return 2;
    }
    obs->rejected++;
    errno=EOPNOTSUPP;
    return -1;
}

ssize_t read(int fd,void *data,size_t n)
{
    if (fd!=bus || fd<0) return syscall(SYS_read,fd,data,n);
    obs->reads++;
    if (phase==CERTIFICATE || phase==SIGNATURE)
        printf("GR86 accessory read selected=%d count=%zu\n",selected,n);
    if (phase==PAIR && selected==0x30 && n==2 && pair_certificate_length) {
        uint8_t *bytes=data;
        bytes[0]=(uint8_t)(pair_certificate_length>>8);
        bytes[1]=(uint8_t)pair_certificate_length;
        selected=-1;
        return 2;
    }
    if (phase==PAIR && selected>=0x31 && selected<=0x3f &&
        n<=128 && certificate_cursor+n<=pair_certificate_length) {
        memcpy(data,pair_certificate+certificate_cursor,n);
        certificate_cursor+=n;
        selected=-1;
        return (ssize_t)n;
    }
    if (phase==PAIR && selected==0x11 && n==2 && pair_signature_length) {
        uint8_t *bytes=data;
        bytes[0]=(uint8_t)(pair_signature_length>>8);
        bytes[1]=(uint8_t)pair_signature_length;
        selected=-1;
        return 2;
    }
    if (phase==PAIR && selected==0x12 && n==pair_signature_length && n) {
        memcpy(data,pair_signature,n);
        selected=-1;
        return (ssize_t)n;
    }
    if (phase==CERTIFICATE && selected==0x30 && n==2) {
        uint8_t *bytes=data;
        bytes[0]=607>>8;
        bytes[1]=607&255;
        selected=-1;
        return 2;
    }
    if (phase==SIGNATURE && selected==0x11 && n==2) {
        uint8_t *bytes=data;
        bytes[0]=0;
        bytes[1]=70;
        selected=-1;
        return 2;
    }
    if (phase==SIGNATURE && selected==0x12 && n==70) {
        uint8_t *bytes=data;
        for (size_t i=0;i<n;i++) bytes[i]=(uint8_t)(i*13u+7u);
        selected=-1;
        return (ssize_t)n;
    }
    if (phase==CERTIFICATE && selected>=0x31 && selected<=0x35 &&
        ((n==128 && certificate_cursor<512) || (n==95 && certificate_cursor==512))) {
        uint8_t *bytes=data;
        for (size_t i=0;i<n;i++) bytes[i]=(uint8_t)((certificate_cursor+i)*17u+3u);
        certificate_cursor+=n;
        if (certificate_cursor>=607) selected=-1;
        return (ssize_t)n;
    }
    if (n!=1 || selected<0) { obs->rejected++; errno=EOPNOTSUPP; return -1; }
    /* Arbitrary lab version. The status byte has no passing test bits. */
    uint8_t value=0;
    if (selected==0) value=5;
    if (selected==2) value=2;
    if (selected==3) value=7;
    if ((phase==SIGNATURE || phase==PAIR) && selected==0x10) value=0x10;
    *(uint8_t *)data=value;
    selected=-1;
    return 1;
}

static int diagnostic(void)
{
    alarm(10);
    void *lib=dlopen("/lib64/libipod-auth.so",RTLD_NOW|RTLD_LOCAL);
    if (!lib) { printf("GR86 accessory load failure %s\n",dlerror()); return 11; }
    int (*version)(uint8_t *,uint8_t *)=dlsym(lib,"AuthenticationGetProtocolVersion");
    int (*test)(uint8_t *,uint8_t *,uint8_t *,uint8_t *)=dlsym(lib,"AuthenticationSelftest");
    int (*get_certificate)(uint16_t *,uint8_t *)=dlsym(lib,"AuthenticationGetCertificate");
    int (*get_signature)(const uint8_t *,uint16_t *,uint8_t *)=dlsym(lib,"AuthenticationGetSignatureData");
    void (*app)(const char *,const char *)=dlsym(lib,"iAP2RegisterAppWithDLT");
    void (*register_ctx)(void)=dlsym(lib,"iAP2RegisterCtxtWithDLT");
    void (*release_ctx)(void)=dlsym(lib,"iAP2DeRegisterCtxtWithDLT");
    void (*release_app)(void)=dlsym(lib,"iAP2DeRegisterAppWithDLT");
    if (!version || !test || !get_certificate || !get_signature || !app || !register_ctx || !release_app || !release_ctx) return 12;
    puts("GR86 accessory library loaded");
    app("GR86","Guest accessory diagnostics");
    register_ctx();
    puts("GR86 accessory logging initialized");
    puts("GR86 accessory starting diagnostic");
    int failed=0;
    if (phase==PAIR) {
        uint8_t certificate[1920]={0},signature[128]={0},first[128]={0};
        uint8_t challenge[20];
        uint16_t certificate_length=0,signature_length=0,first_length=0;
        int certificate_rc=get_certificate(&certificate_length,certificate);
        int certificate_match=!certificate_rc && certificate_length==pair_certificate_length &&
                              !memcmp(certificate,pair_certificate,certificate_length);
        for (unsigned i=0;i<20;i++) challenge[i]=(uint8_t)i;
        int first_rc=get_signature(challenge,&signature_length,signature);
        int first_match=!first_rc && signature_length==pair_signature_length &&
                        !memcmp(signature,pair_signature,signature_length);
        first_length=signature_length;
        memcpy(first,signature,sizeof first);
        for (unsigned i=0;i<20;i++) challenge[i]=(uint8_t)(i+1);
        memset(signature,0,sizeof signature);
        signature_length=0;
        int second_rc=get_signature(challenge,&signature_length,signature);
        int second_match=!second_rc && signature_length==pair_signature_length &&
                         !memcmp(signature,pair_signature,signature_length);
        int fresh=first_length!=signature_length || memcmp(first,signature,signature_length);
        printf("GR86 accessory pair certificate=%d first_signature=%d second_signature=%d fresh=%d sign_requests=%u opens=%u unsupported=%u closed=%d\n",
               certificate_match,first_match,second_match,fresh,pair_signatures,
               obs->opens,obs->rejected,bus==-1);
        failed=!certificate_match || !first_match || !second_match || !fresh ||
               pair_signatures!=2 || obs->opens!=3 || bus!=-1 || obs->rejected;
#if defined(GR86_PAIR_SOCKET_TEST) || defined(GR86_PAIR_TCP_TEST)
        if (pair_serial<0 || syscall(SYS_write,pair_serial,"D",1)!=1) failed=1;
#endif
    } else if (phase==SIGNATURE) {
        uint8_t challenge[20],content[128]={0};
        uint16_t length=0;
        for (unsigned i=0;i<20;i++) challenge[i]=(uint8_t)i;
        int rc=get_signature(challenge,&length,content);
        int matches=length==70;
        for (unsigned i=0;i<70 && matches;i++)
            matches&=content[i]==(uint8_t)(i*13u+7u);
        printf("GR86 accessory signature rc=%d length=%u bytes_match=%d opens=%u configured=%u writes=%u reads=%u unsupported=%u closed=%d\n",
               rc,length,matches,obs->opens,obs->configured,obs->writes,obs->reads,obs->rejected,bus==-1);
        failed=rc || !matches || bus!=-1 || !obs->opens || obs->rejected;
    } else if (phase==CERTIFICATE) {
        uint16_t length=0;
        uint8_t content[1920]={0};
        int rc=get_certificate(&length,content);
        int matches=length==607;
        for (unsigned i=0;i<607 && matches;i++)
            matches&=content[i]==(uint8_t)(i*17u+3u);
        printf("GR86 accessory certificate rc=%d length=%u bytes_match=%d opens=%u configured=%u writes=%u reads=%u unsupported=%u closed=%d\n",
               rc,length,matches,obs->opens,obs->configured,obs->writes,obs->reads,obs->rejected,bus==-1);
        failed=rc || !matches || bus!=-1 || !obs->opens || obs->rejected;
    } else {
        uint8_t out[4]={0xff,0xff,0xff,0xff};
        int rc=phase==SELFTEST?test(out,out+1,out+2,out+3):version(out,out+1);
        int pair=out[0]==2 && out[1]==7;
        int negative=!out[0] && !out[1] && !out[2] && !out[3];
        printf("GR86 accessory phase=%d rc=%d opens=%u configured=%u writes=%u reads=%u unsupported=%u version_match=%d selftests=%u negative=%d closed=%d\n",
               phase,rc,obs->opens,obs->configured,obs->writes,obs->reads,obs->rejected,pair,obs->selftests,negative,bus==-1);
        if (bus!=-1 || !obs->opens || obs->rejected) return 13;
        if (phase==MISSING) failed|=!rc || obs->configured || obs->reads || obs->writes;
        if (phase==OFFLINE) failed|=!rc || !obs->configured || !obs->writes;
        if (phase==VERSION) failed|=rc || !pair || !obs->configured || obs->reads<2 || obs->selftests;
        if (phase==SELFTEST) failed|=rc || !negative || !obs->configured || obs->selftests!=1;
    }
    release_ctx();
    release_app();
    dlclose(lib);
    if (failed) return 14;
    return 0;
}

/* Run each diagnostic with a fresh library. The factory fatal log path
 * can terminate the calling process on a missing or nonresponsive bus.
 * Count bus attempts separately from process status in both controls. */
int main(void)
{
    setbuf(stdout,NULL);
    struct statfs fs;
    if (getppid()!=1 || statfs("/",&fs) || fs.f_type!=EXT4_SUPER_MAGIC || !(fs.f_flags&1) ||
        !access(path,F_OK) || errno!=ENOENT) return 10;
    obs=mmap(NULL,sizeof *obs,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    if (obs==MAP_FAILED) return 15;
#ifdef GR86_LOCAL_PAIR
    const int cases[]={PAIR};
#else
    const int cases[]={VERSION,SELFTEST,CERTIFICATE,SIGNATURE,MISSING,OFFLINE};
#endif
    for (unsigned i=0;i<sizeof cases/sizeof cases[0];i++) {
        phase=cases[i];
        memset(obs,0,sizeof *obs);
        pid_t child=fork();
        if (child<0) return 16;
        if (!child) _exit(diagnostic());
        int status;
        if (waitpid(child,&status,0)!=child) return 17;
        int sig=WIFSIGNALED(status)?WTERMSIG(status):0;
        int exit_code=WIFEXITED(status)?WEXITSTATUS(status):-1;
        printf("GR86 accessory result=%d signal=%d exit=%d opens=%u configured=%u writes=%u reads=%u unsupported=%u\n",
               phase,sig,exit_code,obs->opens,obs->configured,obs->writes,obs->reads,obs->rejected);
        if (!obs->opens || obs->rejected) return 18;
        if (phase==VERSION || phase==SELFTEST || phase==CERTIFICATE || phase==SIGNATURE || phase==PAIR) {
            if (sig || exit_code) return 19;
        } else {
            if (sig!=SIGSEGV && exit_code!=0) return 20;
            if (phase==MISSING && (obs->configured || obs->writes || obs->reads)) return 21;
            if (phase==OFFLINE && (!obs->configured || !obs->writes || obs->reads)) return 22;
        }
    }
    munmap(obs,sizeof *obs);
#ifdef GR86_LOCAL_PAIR
    puts("GR86 accessory local pair diagnostic completed");
#else
    puts("GR86 accessory diagnostics only, self-test negative, no identity");
#endif
    return 0;
}
