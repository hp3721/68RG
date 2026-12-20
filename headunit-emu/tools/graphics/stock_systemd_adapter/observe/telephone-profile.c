/* A14 private bench only. No process attachment, library initializers,
 * writes, identifiers, peer data or arbitrary memory reads. See
 * analysis/graphics/a14-bt-service-registration.md for the field map.
 * Each mask is projected to HFP, SPP, iAP in that order, e.g. 101. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__ || !defined(__x86_64__)
#error Only the x86-64 A14 guest layout is supported
#endif

/* libwcp 9d62d5c3e9: /WCCM/wccm aliases /WCCM/GLOBAL. Header 0x50,
 * /WCP 0xa68400, /WCSSM 0x28000, and two 32-bit guards per group. */
enum {
    SHM_SIZE=0x1aa38d0,
    BASE=0x50+0xa68400+8+0x28000+8+4, GROUP_BYTES=0xcd000,
    COMMON=0x20, INFO=0xf1a0, BTDA=0x31200
};
struct snapshot {
    uint32_t detected, available, selection, module;
    uint16_t tel, av, active, internal, boot, requested, started;
    uint8_t component, enabled;
};

static bool markers(int fd) {
    struct stat st;
    uint32_t start, end;
    return syscall(SYS_fstat, fd, &st)==0 && S_ISREG(st.st_mode)
        && st.st_size==SHM_SIZE
        && pread(fd,&start,4,BASE-4)==4 && start==UINT32_C(0xaaaaaaaa)
        && pread(fd,&end,4,BASE+GROUP_BYTES)==4 && end==start;
}

static bool sample(int fd, struct snapshot *s) {
    if (!markers(fd)) return false;
#define GET(dest,offset) \
    if (pread(fd,&s->dest,sizeof(s->dest),BASE+(offset))!=(ssize_t)sizeof(s->dest)) return false
    GET(detected, INFO+0x6324);
    GET(available, INFO+0x632c);
    GET(selection, 0xf0ec);
    GET(module, INFO+0x5dcc);
    GET(tel, COMMON+0xc);
    GET(av, COMMON+0xe);
    GET(component, BTDA+0xa9);
    GET(enabled, BTDA+0xaa);
    GET(active, BTDA+0xd3a);
    GET(internal, BTDA+0xd38);
    GET(boot, BTDA+0xd4c);
    GET(requested, BTDA+0x10b6);
    GET(started, BTDA+0xd4e);
#undef GET
    return markers(fd);
}

/* A14 registration map in analysis/graphics/a14-registration-counts.md.
 * Only the active byte of each 32-byte row may be read. The two lists
 * overlap logically, so their counts must stay separate. */
struct registration {
    uint16_t cma, btmc;
    uint8_t active[2][5];
};

static bool registration_sample(int fd, struct registration *r) {
    static const off_t rows[2]={BASE+INFO+0x5dd0, BASE+INFO+0x5fb0};
    uint8_t component, enabled;
    if (!markers(fd)
        || pread(fd,&component,1,BASE+BTDA+0xa9)!=1 || component!=1
        || pread(fd,&enabled,1,BASE+BTDA+0xaa)!=1 || enabled!=1
        || pread(fd,&r->cma,2,BASE+COMMON)!=2 || r->cma>0xff
        || pread(fd,&r->btmc,2,BASE+BTDA+0xe)!=2 || r->btmc<2 || r->btmc>=0x25)
        return false;
    for (unsigned list=0; list<2; ++list) {
        for (unsigned i=0; i<5; ++i) {
            uint8_t *active=&r->active[list][i];
            if (pread(fd,active,1,rows[list]+0x20*i)!=1 || *active>1) return false;
        }
    }
    return markers(fd);
}

static bool stable_registration(int fd, struct registration *r) {
    struct registration check;
    return registration_sample(fd,r) && registration_sample(fd,&check)
        && r->cma==check.cma && r->btmc==check.btmc
        && !memcmp(r->active,check.active,sizeof(r->active));
}

static const char *cma_phase(uint16_t state) {
    switch (state) {
        case 0xa4: return "a4";
        case 0xa5: return "a5";
        case 0xa6: return "a6";
        case 0xa8: return "a8";
        case 0xab: return "ab";
        default: return state>=0xa0 && state<=0xab ? "reg" : "other";
    }
}

static const char *btmc_phase(uint16_t state) {
    switch (state) {
        case 3: case 4: return "reg";
        case 5: return "wait";
        case 6: return "connect";
        case 7: return "sdp";
        case 8: return "finish";
        case 9: return "cancel";
        default: return "other";
    }
}

static void report_registration(FILE *out, long t, const struct registration *r) {
    if (!r) {
        fprintf(out,"GR86_TEL_REG t=%ld status=unknown\n",t);
        return;
    }
    unsigned count[2]={0};
    for (unsigned list=0; list<2; ++list)
        for (unsigned i=0; i<5; ++i) count[list]+=r->active[list][i];
    fprintf(out,"GR86_TEL_REG t=%ld status=ok list1=%u list4=%u cma=%s btmc=%s\n",
            t,count[0],count[1],cma_phase(r->cma),btmc_phase(r->btmc));
}

static char flag(uint32_t value) { return value==0 ? '0' : value==1 ? '1' : '?'; }
static unsigned mask(uint16_t value) {
    return 100u*!!(value&1u)+10u*!!(value&0x40u)+!!(value&0x80u);
}
static bool isolated_run(char *line) {
    for (char *p=strtok(line," \n"); p; p=strtok(NULL," \n"))
        if (!strcmp(p,"gr86.controller_fixture=1") || !strcmp(p,"gr86.bench_compare=1")) return true;
    return false;
}
static bool fixture(void) {
    char line[4096];
    int fd=open("/proc/cmdline",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return false;
    ssize_t n=read(fd,line,sizeof(line)-1);
    close(fd);
    if (n<=0 || line[n-1]!='\n') return false;
    line[n]=0;
    return isolated_run(line);
}

static char gpio(void) {
    int fd=open("/sys/class/gpio/gpio449/value",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return '?';
    char bytes[3];
    ssize_t n=read(fd,bytes,sizeof(bytes));
    close(fd);
    if (n!=2 || bytes[1]!='\n') return '?';
    return flag((unsigned)(bytes[0]-'0'));
}

int main(void) {
    struct timespec now;
    if (!fixture() || clock_gettime(CLOCK_BOOTTIME,&now)) return 1;
    int fd=open("/dev/shm/WCP_SHM_MEM",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    struct snapshot a={0}, b={0};
    const char *reason=NULL;
    if (fd<0) reason="unavailable";
    else if (!sample(fd,&a) || !sample(fd,&b)) reason="layout";
    else if (memcmp(&a,&b,sizeof(a))) reason="changing";
    struct registration reg;
    bool known=!reason && a.component==1 && a.enabled==1 && stable_registration(fd,&reg);
    if (fd>=0) close(fd);
    char input=gpio();
    if (reason) {
        printf("GR86_TEL_PROFILE t=%ld gpio449=%c status=%s\n",now.tv_sec,input,reason);
        report_registration(stdout,now.tv_sec,NULL);
        return 0;
    }
    printf("GR86_TEL_PROFILE t=%ld gpio449=%c status=ok detected=%c available=%c "
           "selection=%c module=%c tel=%03u av=%c component=%c enabled=%c active=%03u internal=%03u "
           "boot=%03u requested=%03u started=%03u\n",now.tv_sec,input,
           flag(a.detected),flag(a.available),flag(a.selection),
           a.module==2 ? '2' : flag(a.module),mask(a.tel),flag(!!(a.av&0x20u)),
           flag(a.component),flag(a.enabled),mask(a.active),mask(a.internal),
           mask(a.boot),mask(a.requested),mask(a.started));
    report_registration(stdout,now.tv_sec,known ? &reg : NULL);
    return 0;
}
