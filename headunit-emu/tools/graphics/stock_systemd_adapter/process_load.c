/* Opt-in A14 diagnostic. No arguments, configuration or output files.
 * GR86_LOAD reports guest monotonic ms, elapsed ms, busy % per vCPU,
 * process CPU ms (all threads), then AIR leader last CPU, decimal affinity
 * bit mask, nice, threads and group major-fault delta.
 * GR86_LOAD_MAIN gives each leader's CPU ms and run-queue wait ms (*w).
 * -1 means unavailable or a new baseline, except nice uses -99.
 * A zero wait counter may also mean runtime wait accounting is disabled.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

typedef unsigned long long count_t;
enum { AIR, WESTON, COMP, KEY, BUS, VIEW, SETTING, ROLES, CORES=3 };
static const char *const names[ROLES]={
    "AIRPlayer","weston","gr86-compositor","key","bus_proxy","ViewManager","system_setting_"
};
struct counters {
    count_t born,ticks,major,run,wait;
    int cpu,nice,threads;
    bool valid,schedstat,leader;
};
struct process {
    int dir;
    pid_t pid;
    struct counters previous;
};
struct core { count_t busy,other; bool valid; };
struct interval {
    int busy[CORES],group[ROLES],main[ROLES],wait[ROLES];
    int cpu,mask,nice,threads,major;
};

static bool read_at(int dir,const char *name,char *out,size_t size)
{
    int fd=openat(dir,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return false;
    ssize_t n;
    do n=read(fd,out,size-1); while (n<0 && errno==EINTR);
    close(fd);
    if (n<=0) return false;
    out[n]='\0';
    return true;
}

static bool read_stat(const struct process *,int,const char *,struct counters *);
/* Some AIR builds have a one-thread launcher and a separate player sharing
 * the same executable. Resolve by the image's inode, then prefer the process
 * with the most threads. No command lines, environment or arbitrary names
 * are disclosed. Refresh an initially single-thread match on discovery. */
static bool player_image(int dir,const char *path,const struct stat *image)
{
    struct stat exe;
    /* Use x86-64 Linux newfstatat directly. A14 predates the glibc 2.33
     * public fstatat symbol emitted by the host's current headers. */
    return image->st_ino && syscall(SYS_newfstatat,dir,path,&exe,0)==0 &&
           exe.st_dev==image->st_dev && exe.st_ino==image->st_ino;
}

static void discover(DIR *proc,struct process *p)
{
    struct stat image={0};
    if (syscall(SYS_newfstatat,AT_FDCWD,"/usr/etc/adobeair/bin/AIRPlayer",&image,0)!=0)
        image.st_ino=0;
    int best=p[AIR].dir>=0 ? p[AIR].previous.threads : 0;
    bool check_air=best<=1;
    int missing=0;
    for (int i=0;i<ROLES;i++) missing+=p[i].dir<0;
    if (!missing && !check_air) return;
    rewinddir(proc);
    struct dirent *entry;
    while ((missing || check_air) && (entry=readdir(proc))) {
        const char *s=entry->d_name;
        if (*s<'1' || *s>'9') continue;
        char *end;
        long id=strtol(s,&end,10);
        if (*end || id<1 || id>INT_MAX) continue;
        char path[32],comm[18];
        if (check_air && image.st_ino && id!=p[AIR].pid) {
            snprintf(path,sizeof path,"%d/exe",(int)id);
            if (player_image(dirfd(proc),path,&image)) {
                struct process candidate={.dir=openat(dirfd(proc),s,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW),
                                          .pid=(pid_t)id};
                struct counters v={0};
                if (candidate.dir<0) continue;
                if (player_image(candidate.dir,"exe",&image) &&
                    read_stat(&candidate,AIR,"stat",&v) && v.threads>best) {
                    if (p[AIR].dir>=0) close(p[AIR].dir);
                    else missing--;
                    p[AIR]=candidate;
                    best=v.threads;
                } else close(candidate.dir);
                continue;
            }
        }
        if (!missing) continue;
        snprintf(path,sizeof path,"%d/comm",(int)id);
        if (!read_at(dirfd(proc),path,comm,sizeof comm)) continue;
        size_t len=strlen(comm);
        if (!len || comm[len-1]!='\n') continue;
        comm[len-1]='\0';
        for (int i=0;i<ROLES;i++) {
            if ((i==AIR && image.st_ino) || p[i].dir>=0 || strcmp(comm,names[i])) continue;
            int dir=openat(dirfd(proc),s,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
            if (dir>=0) {
                p[i]=(struct process){.pid=(pid_t)id,.dir=dir};
                missing--;
            }
            break;
        }
    }
}

static bool read_stat(const struct process *p,int role,const char *path,struct counters *v)
{
    char line[2048],comm[16],state;
    int pid;
    count_t user,system;
    if (!read_at(p->dir,path,line,sizeof line)) return false;
    /* Linux proc_pid_stat fields 1–3,12,14,15,19,20,22,39. All allowed
     * names fit TASK_COMM_LEN, with no whitespace or parentheses. */
    int n=sscanf(line,"%d (%15[^)]) %c"
                      " %*s %*s %*s %*s %*s %*s %*s %*s"
                      " %llu %*s %llu %llu %*s %*s %*s %d %d %*s %llu"
                      " %*s %*s %*s %*s %*s %*s %*s %*s"
                      " %*s %*s %*s %*s %*s %*s %*s %*s %d",
                 &pid,comm,&state,&v->major,&user,&system,&v->nice,&v->threads,&v->born,&v->cpu);
    if (n!=10 || pid!=p->pid || (role!=AIR && strcmp(comm,names[role])) ||
        state=='Z' || state=='X' || state=='x' || v->threads<1 || v->cpu<0 ||
        v->nice < -20 || v->nice>19 || user>ULLONG_MAX-system) return false;
    v->ticks=user+system;
    v->valid=true;
    return true;
}

static void read_leader(const struct process *p,int role,struct counters *v)
{
    char line[128];
    count_t slices;
    /* /proc/PID/schedstat is for the thread-group leader only. */
    if (read_at(p->dir,"schedstat",line,sizeof line) &&
        sscanf(line,"%llu %llu %llu",&v->run,&v->wait,&slices)==3 &&
        (v->run || v->wait || slices)) {
        v->schedstat=v->leader=true;
        return;
    }
    char path[48];
    snprintf(path,sizeof path,"task/%d/stat",(int)p->pid);
    struct counters thread={0};
    if (read_stat(p,role,path,&thread) && thread.born==v->born) {
        v->run=thread.ticks;
        v->leader=true;
    }
}

static int air_mask(pid_t pid)
{
    cpu_set_t cpus;
    if (sched_getaffinity(pid,sizeof cpus,&cpus)) return -1;
    int mask=0,count=0;
    for (int i=0;i<CORES;i++) if (CPU_ISSET(i,&cpus)) {
        mask|=1<<i;
        count++;
    }
    return count && CPU_COUNT(&cpus)==count ? mask : -1;
}

static int delta(count_t now,count_t before,count_t units)
{
    if (now<before || now-before>ULLONG_MAX/1000) return -1;
    count_t ms=(now-before)*1000/units;
    return ms>INT_MAX ? -1 : (int)ms;
}

static void sample_process(struct process *p,int role,count_t hz,struct interval *out)
{
    struct counters v={0},old=p->previous;
    out->group[role]=out->main[role]=out->wait[role]=-1;
    if (p->dir<0) return;
    if (!read_stat(p,role,"stat",&v)) {
        close(p->dir);
        *p=(struct process){.dir=-1};
        return;
    }
    read_leader(p,role,&v);
    p->previous=v;
    if (role==AIR) {
        out->cpu=v.cpu;
        out->mask=air_mask(p->pid);
        out->nice=v.nice;
        out->threads=v.threads;
    }
    if (!old.valid || old.born!=v.born) return;
    out->group[role]=delta(v.ticks,old.ticks,hz);
    if (role==AIR && v.major>=old.major && v.major-old.major<=INT_MAX)
        out->major=(int)(v.major-old.major);
    if (v.leader && old.leader && v.schedstat==old.schedstat) {
        out->main[role]=delta(v.run,old.run,v.schedstat ? 1000000000ULL : hz);
        if (v.schedstat) out->wait[role]=delta(v.wait,old.wait,1000000000ULL);
    }
}

static void sample_cores(int dir,struct core *previous,struct interval *out)
{
    struct core current[CORES]={0};
    char buf[2048];
    if (read_at(dir,"stat",buf,sizeof buf)) {
        char *save=NULL;
        for (char *line=strtok_r(buf,"\n",&save);line;line=strtok_r(NULL,"\n",&save)) {
            if (strncmp(line,"cpu",3)) break;
            if (line[3]<'0' || line[3]>'2' || line[4]!=' ') continue;
            int i;
            count_t u,n,s,idle,io,irq,soft,steal;
            if (sscanf(line,"cpu%d %llu %llu %llu %llu %llu %llu %llu %llu",
                       &i,&u,&n,&s,&idle,&io,&irq,&soft,&steal)!=9 ||
                i<0 || i>=CORES) continue;
            /* guest and guest_nice are already included in user and nice. */
            current[i]=(struct core){u+n+s+irq+soft,idle+io+steal,true};
        }
    }
    for (int i=0;i<CORES;i++) {
        struct core a=previous[i],b=current[i];
        previous[i]=b;
        out->busy[i]=-1;
        if (!a.valid || !b.valid || b.busy<a.busy || b.other<a.other) continue;
        count_t busy=b.busy-a.busy,total=busy+(b.other-a.other);
        if (total>=busy && total && total<=ULLONG_MAX/101)
            out->busy[i]=(int)((100*busy+total/2)/total);
    }
}

static bool report(const struct interval *v,count_t now,count_t elapsed)
{
    /* One bounded write for both lines. No data-derived strings or PIDs. */
    char buf[640];
    int len=snprintf(buf,sizeof buf,
        "GR86_LOAD ms=%llu dt=%llu c0=%d c1=%d c2=%d air=%d weston=%d comp=%d"
        " key=%d bus=%d view=%d setting=%d cpu=%d mask=%d nice=%d threads=%d maj=%d\n"
        "GR86_LOAD_MAIN ms=%llu air=%d aw=%d weston=%d ww=%d comp=%d cw=%d"
        " key=%d kw=%d bus=%d bw=%d view=%d vw=%d setting=%d sw=%d\n",
        now,elapsed,v->busy[0],v->busy[1],v->busy[2],
        v->group[AIR],v->group[WESTON],v->group[COMP],v->group[KEY],
        v->group[BUS],v->group[VIEW],v->group[SETTING],
        v->cpu,v->mask,v->nice,v->threads,v->major,now,
        v->main[AIR],v->wait[AIR],v->main[WESTON],v->wait[WESTON],
        v->main[COMP],v->wait[COMP],v->main[KEY],v->wait[KEY],
        v->main[BUS],v->wait[BUS],v->main[VIEW],v->wait[VIEW],
        v->main[SETTING],v->wait[SETTING]);
    if (len<=0 || (size_t)len>=sizeof buf) return false;
    ssize_t n;
    do n=write(STDOUT_FILENO,buf,(size_t)len); while (n<0 && errno==EINTR);
    return n==len;
}

static count_t millis(struct timespec t)
{
    return (count_t)t.tv_sec*1000+t.tv_nsec/1000000;
}

int main(void)
{
    long hz=sysconf(_SC_CLK_TCK);
    if (hz<=0) return 2;
    DIR *proc=opendir("/proc");
    if (!proc) return 2;
    struct process p[ROLES]={0};
    struct core cores[CORES]={0};
    for (int i=0;i<ROLES;i++) p[i].dir=-1;
    count_t last=0,next_discovery=0;
    bool baseline=true;
    for (;;) {
        struct timespec t;
        if (clock_gettime(CLOCK_MONOTONIC,&t)) break;
        count_t now=millis(t);
        if (now>=next_discovery) {
            discover(proc,p);
            next_discovery=now+(baseline ? 2000 : 10000);
            if (clock_gettime(CLOCK_MONOTONIC,&t)) break;
            now=millis(t);
        }
        struct interval v={.cpu=-1,.mask=-1,.nice=-99,.threads=-1,.major=-1};
        sample_cores(dirfd(proc),cores,&v);
        for (int i=0;i<ROLES;i++) sample_process(&p[i],i,(count_t)hz,&v);
        if (!baseline && now>last && !report(&v,now,now-last)) break;
        last=now;
        baseline=false;
        t.tv_sec++;
        int rc;
        do rc=clock_nanosleep(CLOCK_MONOTONIC,TIMER_ABSTIME,&t,NULL); while (rc==EINTR);
        if (rc) break;
    }
    for (int i=0;i<ROLES;i++) if (p[i].dir>=0) close(p[i].dir);
    closedir(proc);
    return 2;
}
