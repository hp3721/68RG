/* Read cumulative library entry counts only. Sampling bounds the observation
 * time, never drives a transition and cannot authorize a phone or a handoff.
 * Pair-specific service starts with the guest tracefs root as its cwd. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CORE "/lib64/libcarplay-plugin-core.so"
#define COMPOSITE "/usr/lib64/libcarplay_composite.so"
#define WCM "/usr/lib64/libwcm.so"
static const struct { const char *name,*library; } entries[]={
    {"create",CORE},{"setup",CORE},{"start",CORE},{"teardown",CORE},
    {"screen_setup",CORE},{"screen_start",CORE},{"screen_stop",CORE},
    {"disable_bt",COMPOSITE},{"session_start",COMPOSITE},{"session_end",COMPOSITE},
    {"disconnect",WCM},{"indication",WCM},{"watchdog",WCM}
};
enum { N=sizeof entries/sizeof entries[0] };

static int status_is(const char *name, int expected)
{
    FILE *f=fopen(name,"re");
    if (!f) return 0;
    int ok=fgetc(f)==expected && fgetc(f)=='\n' && fgetc(f)==EOF && !ferror(f);
    return !fclose(f) && ok;
}

static int sample(uint32_t *values)
{
    char line[384];
    unsigned seen=0;
    if (!status_is("instances/gr86_rx/tracing_on",'0') ||
        !status_is("instances/gr86_rx/events/gr86_rx/enable",'1')) return 0;
    FILE *f=fopen("uprobe_profile","re");
    if (!f) return 0;
    while (fgets(line,sizeof line,f)) {
        if (!strchr(line,'\n')) goto bad;
        char *file=strtok(line," \t\n"),*event=strtok(NULL," \t\n");
        if (!file || !event || strncmp(event,"rx_",3)) continue;
        for (unsigned i=0;i<N;i++) {
            if (strcmp(event+3,entries[i].name)) continue;
            char *s=strtok(NULL," \t\n");
            if ((seen&(1u<<i)) || strcmp(file,entries[i].library) || !s || strlen(s)>10 ||
                strtok(NULL," \t\n")) goto bad;
            uint64_t count=0;
            for (;*s;s++) {
                if (*s<'0' || *s>'9') goto bad;
                count=count*10+(*s-'0');
            }
            if (count>UINT32_MAX) goto bad;
            seen|=1u<<i;
            values[i]=(uint32_t)count;
        }
    }
    if (ferror(f) || seen!=(1u<<N)-1) goto bad;
    return !fclose(f);
bad:
    fclose(f);
    return 0;
}

static int publish(const uint32_t *values)
{
    struct timespec now;
    if (clock_gettime(CLOCK_BOOTTIME,&now)) return 0;
    char row[512];
    int n=snprintf(row,sizeof row,"GR86_RX_ENTRIES ms=%ld",now.tv_sec*1000L+now.tv_nsec/1000000);
    if (n<0 || n>=(int)sizeof row) return 0;
    for (unsigned i=0;i<N;i++) {
        int len=snprintf(row+n,sizeof row-n," %s=%u",entries[i].name,values[i]);
        if (len<=0 || len>=(int)sizeof row-n) return 0;
        n+=len;
    }
    row[n++]='\n';
    return write(1,row,n)==n;
}

int main(void)
{
    uint32_t current[N],last[N]={0};
    int first=1;
    for (;;) {
        if (!sample(current)) break;
        if (first || memcmp(last,current,sizeof last)) {
            for (unsigned i=0;i<N;i++) if (current[i]<last[i]) goto done;
            if (!publish(current)) return 1;
            memcpy(last,current,sizeof last);
            first=0;
        }
        /* Coalesce simultaneous entries in the same observation interval. */
        if (nanosleep(&(struct timespec){.tv_nsec=100000000L},NULL)) break;
    }
done:
    dprintf(1,"GR86_RX_ENTRIES state=unknown\n");
    return 1;
}
