/* A14 emulator-only bridge from the stock receiver callback to stock UI state.
 *
 * The factory composite callback reports session start/end to carplay_ps, but
 * its wireless path does not set the separate CarPlayService connection state.
 * This opt-in test shim leaves all stock callbacks in place and uses the same
 * exported state methods as the factory USB start path. Never stage it in a
 * vehicle: the stock callback has no transport or authenticated peer field.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <stdio.h>

typedef void (*callback_fn)(uint8_t, uint16_t, uint16_t, void *);
typedef int (*init_fn)(int, callback_fn *);
typedef void *(*instance_fn)(void);
typedef void (*get_state_fn)(void *, int *, int *, int *, int *);
typedef void (*set_state_fn)(void *, int, int, int, int);
typedef int (*notify_state_fn)(void *, int, int, int, int);

static callback_fn stock_callback;
static atomic_int bridge_owned;

static void marker(const char *event, int result)
{
    char line[104];
    int size=snprintf(line,sizeof line,"GR86_EMU_CARPLAY_UI event=%s result=%d\n",
                      event,result);
    if (size<=0 || (size_t)size>=sizeof line) return;
    int fd=open("/dev/ttyS0",O_WRONLY|O_NONBLOCK|O_CLOEXEC);
    if (fd>=0) {
        (void)syscall(SYS_write,fd,line,(size_t)size);
        close(fd);
    }
}

static void state_transition(int connected)
{
    instance_fn data_instance=(instance_fn)dlsym(
        RTLD_DEFAULT,"_ZN16CCarplayDataInfo11GetInstanceEv");
    instance_fn listener_instance=(instance_fn)dlsym(
        RTLD_DEFAULT,"_ZN23CCarplayControlListener11GetInstanceEv");
    get_state_fn get=(get_state_fn)dlsym(RTLD_DEFAULT,
        "_ZN16CCarplayDataInfo15GetCarplayStateEP14E_ACTIVE_STATES1_S1_S1_");
    set_state_fn set=(set_state_fn)dlsym(RTLD_DEFAULT,
        "_ZN16CCarplayDataInfo15SetCarplayStateE14E_ACTIVE_STATES0_S0_S0_");
    notify_state_fn notify=(notify_state_fn)dlsym(RTLD_DEFAULT,
        "_ZN23CCarplayControlListener18NotifyCarplayStateE14E_ACTIVE_STATES0_S0_S0_");
    if (!data_instance || !listener_instance || !get || !set || !notify) {
        marker("symbols_unavailable",-1);
        return;
    }
    void *data=data_instance();
    void *listener=listener_instance();
    if (!data || !listener) {
        marker("instances_unavailable",-1);
        return;
    }
    int current=0,telephone=0,voice=0,navigation=0;
    get(data,&current,&telephone,&voice,&navigation);
    if (connected) {
        if (current!=0 || atomic_exchange(&bridge_owned,1)) return;
        set(data,1,telephone,voice,navigation);
        marker("connected",notify(listener,1,telephone,voice,navigation));
    } else {
        if (!atomic_exchange(&bridge_owned,0) || current!=1) return;
        set(data,0,telephone,voice,navigation);
        marker("disconnected",notify(listener,0,telephone,voice,navigation));
    }
}

static void callback(uint8_t op_type, uint16_t function_id,
                     uint16_t length, void *payload)
{
    if (stock_callback) stock_callback(op_type,function_id,length,payload);
    /* The disposable emulator profile has no USB phone. The zero-length
     * factory events are not sufficient to classify transport on a car. */
    if (op_type==2 && length==0) {
        if (function_id==0x4004) state_transition(1);
        else if (function_id==0x4005) state_transition(0);
    }
}

int carPlayControlInit(int module, callback_fn *table)
{
    init_fn original=(init_fn)dlsym(RTLD_NEXT,"carPlayControlInit");
    if (!original) return -1;
    if (module!=2 || !table || !*table ||
        !getenv("GR86_EMU_WIRELESS_ONLY") ||
        strcmp(getenv("GR86_EMU_WIRELESS_ONLY"),"1"))
        return original(module,table);
    stock_callback=*table;
    callback_fn wrapped=callback;
    int result=original(module,&wrapped);
    marker("registration",result);
    return result;
}
