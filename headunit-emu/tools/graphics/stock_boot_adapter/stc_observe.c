/* A14 x86-64 QNX, private emulator diagnostic. Observe library boundaries
 * of the real stc. Only fixed /dev/can opens and two known control codes
 * are classified. No property, callback, address, or packet contents are
 * read. Calls run once with the original arguments. An optional test board
 * provisions a new, empty QEMU settings disk after native PDM startup. */
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <errno.h>
#include <devctl.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "sc_observe.h"

/* ABI from 16465-stc and 16707-libVehicleParametersvcontainer. */
#define INITIALIZE _ZN8nativesc17vehicle_parameter23VehicleParameterService10InitializeEv
#define SET_INPUT _ZN8nativesc17vehicle_parameter23VehicleParameterService21_Param_Current_IndataclERKNS0_17_STR_Param_IndataE
#define START _ZN2sc13ServiceFacade5StartEv
#define STRINGIFY_(x) #x
#define STRINGIFY(x) STRINGIFY_(x)
extern int pdm_initialize(const void *, unsigned);
extern unsigned char INITIALIZE(void *);
extern int SET_INPUT(void *, const void *);
extern unsigned char START(void *);
extern int DISPLIB_Can_Init(void *, void *);
extern int Dispcanlib_canInit(void *, void *);
extern int Dispcanlib_canStart(void);
extern int DISPLIB_Met_Init(unsigned, void *, void *, void *);
extern int DFW_loop(void *);

#define NATIVE(name, sym) static __typeof__(&sym) name
NATIVE(real_pdm, pdm_initialize);
NATIVE(real_initialize, INITIALIZE);
NATIVE(real_set, SET_INPUT);
NATIVE(real_start, START);
NATIVE(real_can, DISPLIB_Can_Init);
NATIVE(real_can_setup, Dispcanlib_canInit);
NATIVE(real_can_start, Dispcanlib_canStart);
NATIVE(real_devctl, devctl);
NATIVE(real_open, open);
NATIVE(real_meter, DISPLIB_Met_Init);
NATIVE(real_loop, DFW_loop);

static int output = -1;
static unsigned seen[STC_END];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static void outcome(enum stc_event_type type, int value, int code) {
    int saved = errno;
    /* First negative, zero, and positive outcome of each kind only. */
    unsigned flag = value < 0 ? 1 : value > 0 ? 4 : 2;
    if (output >= 0 && !(__sync_fetch_and_or(&seen[type], flag) & flag)) {
        struct timespec t = { 0, 0 };
        struct sc_event item;
        clock_gettime(CLOCK_MONOTONIC, &t);
        item.ms = (uint32_t)(t.tv_sec * 1000 + t.tv_nsec / 1000000);
        item.type = type;
        item.result = (value > 0) - (value < 0);
        item.error = code >= 0 && code <= 512 ? code : -1;
        if (pthread_mutex_lock(&lock) == 0) {
            (void)write(output, &item, sizeof(item));
            pthread_mutex_unlock(&lock);
        }
    }
    errno = saved;
}
static void record(enum stc_event_type type, int value) {
    outcome(type, value, 0);
}

#define LOOKUP(fn, sym) fn = dlsym(RTLD_NEXT, STRINGIFY(sym))
__attribute__((constructor)) static void setup(void) {
    int saved = errno;
    unsetenv("LD_PRELOAD");
    LOOKUP(real_pdm, pdm_initialize);
    LOOKUP(real_initialize, INITIALIZE);
    LOOKUP(real_set, SET_INPUT);
    LOOKUP(real_start, START);
    LOOKUP(real_can, DISPLIB_Can_Init);
    LOOKUP(real_can_setup, Dispcanlib_canInit);
    LOOKUP(real_can_start, Dispcanlib_canStart);
    LOOKUP(real_devctl, devctl);
    LOOKUP(real_open, open);
    LOOKUP(real_meter, DISPLIB_Met_Init);
    LOOKUP(real_loop, DFW_loop);
    output = open(STC_EVENTS_FILE, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    record(STC_INIT, !!(real_pdm && real_initialize && real_set && real_start &&
                       real_can && real_meter && real_loop && real_can_setup &&
                       real_can_start && real_devctl && real_open));
    errno = saved;
}

#ifdef GR86_QEMU_TG1CMM_MODEL
#include "qemu_stc_model.h"
#endif
#define REQUIRE(fn, sym, fail) do { if (!(fn)) { int saved = errno; LOOKUP(fn, sym); \
    if (!(fn)) { errno = ENOSYS; return (fail); } errno = saved; } } while (0)
int pdm_initialize(const void *name, unsigned number) {
    int value;
    REQUIRE(real_pdm, pdm_initialize, -1);
    value = real_pdm(name, number);
    record(STC_PDM, value);
#ifdef GR86_QEMU_TG1CMM_MODEL
    if (value == 0 && name && !strcmp((const char *)name, "STC")) {
        int saved = errno;
        provision_qemu_model();
        errno = saved;
    }
#endif
    return value;
}
unsigned char INITIALIZE(void *self) {
    unsigned char value;
    REQUIRE(real_initialize, INITIALIZE, 0);
    value = real_initialize(self);
    record(STC_INITIALIZE, value);
    return value;
}
int SET_INPUT(void *self, const void *data) {
    int value;
    REQUIRE(real_set, SET_INPUT, 0);
    value = real_set(self, data);
    record(STC_SET, value);
    return value;
}
unsigned char START(void *self) {
    unsigned char value;
    REQUIRE(real_start, START, 0);
    value = real_start(self);
    record(STC_START, value);
    return value;
}
int DISPLIB_Can_Init(void *ctx, void *callback) {
    int value;
    REQUIRE(real_can, DISPLIB_Can_Init, -1);
    value = real_can(ctx, callback);
    record(STC_CAN, value);
    return value;
}
int Dispcanlib_canInit(void *ctx, void *callback) {
    int value;
    REQUIRE(real_can_setup, Dispcanlib_canInit, -1);
    value = real_can_setup(ctx, callback);
    record(STC_CAN_SETUP, value);
    return value;
}
int Dispcanlib_canStart(void) {
    int value;
    REQUIRE(real_can_start, Dispcanlib_canStart, -1);
    value = real_can_start();
    record(STC_CAN_START, value);
    return value;
}
int open(const char *path, int flags, ...) {
    int value;
    REQUIRE(real_open, open, -1);
    if (flags & O_CREAT) {
        va_list arg;
        mode_t mode;
        va_start(arg, flags);
        mode = va_arg(arg, mode_t);
        va_end(arg);
        return real_open(path, flags, mode);
    }
    value = real_open(path, flags);
    if (output >= 0 && !strcmp(path, "/dev/can") &&
        (flags == O_RDONLY || flags == O_WRONLY))
        outcome(flags == O_RDONLY ? STC_CAN_R : STC_CAN_W,
                value < 0 ? -1 : 0, value < 0 ? errno : 0);
    return value;
}
int devctl(int fd, int cmd, void *data, size_t bytes, int *info) {
    int value;
    REQUIRE(real_devctl, devctl, ENOSYS);
    value = real_devctl(fd, cmd, data, bytes, info);
    if ((unsigned)cmd == 0x82820507U || (unsigned)cmd == 0x80020505U)
        outcome((unsigned)cmd == 0x82820507U ? STC_CAN_MASK : STC_CAN_REGISTER,
                value, value < 0 ? errno : value);
    return value;
}
int DISPLIB_Met_Init(unsigned id, void *a, void *b, void *c) {
    int value;
    REQUIRE(real_meter, DISPLIB_Met_Init, -1);
    value = real_meter(id, a, b, c);
    record(STC_METER, value);
    return value;
}
int DFW_loop(void *context) {
    int value;
    REQUIRE(real_loop, DFW_loop, -1);
    record(STC_LOOP_IN, 0);
    value = real_loop(context);
    record(STC_LOOP_OUT, value);
    return value;
}
