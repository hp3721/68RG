/* Private A14 x86-64 QNX emulator. Observe the startup of CANMID_UART.
 * The ABI below follows the actual PLT calls and ELF exports of 16397,
 * 17067 (libcanrcv), 17071 (libexfmlib), 17074 (libioc), 17070 (libdu_opn)
 * and 16735 (libstc_if). Only the IOC status header is classified.
 * Request, reply, object, mask and callback arguments remain opaque. */
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "canmid_observe.h"

/* Callback pointers occupy a single integer-class register on A14.
 * The observer never dereferences them or interprets their prototypes. */
typedef void (*opaque_callback)(void);

static int output = -1;
static pthread_key_t scope_key;
static int have_key;
static unsigned seen[CANMID_END];
static unsigned broken_stream;

static void append_events(const void *rows, size_t length) {
    ssize_t n;
    if (__atomic_load_n(&broken_stream, __ATOMIC_RELAXED)) return;
    n = write(output, rows, length);
    /* Never append further records after a partial frame. Observation is
     * best effort. Failure cannot affect the native call or its result. */
    if (n > 0 && (size_t)n != length)
        __atomic_store_n(&broken_stream, 1, __ATOMIC_RELAXED);
}

static void record(enum canmid_event_type type, int value, int error) {
    int saved = errno;
    unsigned bit = error ? 8u : value < 0 ? 1u : value > 0 ? 4u : 2u;
    /* Bound repeated requests. One append per event and return sign. */
    if (output >= 0 && !(__sync_fetch_and_or(&seen[type], bit) & bit)) {
        struct timespec t;
        if (clock_gettime(CLOCK_MONOTONIC, &t) == 0) {
            struct sc_event event;
            event.ms = (uint32_t)(t.tv_sec * 1000 + t.tv_nsec / 1000000);
            event.type = type;
            event.result = (value > 0) - (value < 0);
            event.error = error;
            append_events(&event, sizeof(event));
        }
    }
    errno = saved;
}

/* Uppercase CANLIB is the public interface. Lowercase Canlib is the
 * implementation reached through separately exported PLT entries. */
#define CANMID_APIS(X) \
    X(CANLIB_Initialize, CANMID_INIT, (opaque_callback cb), (cb)) \
    X(Canlib_Init, CANMID_CORE, (void), ()) \
    X(Canlib_failureInit, CANMID_FAILURE_INIT, (void *ctx), (ctx)) \
    X(Canlib_Init_pdm, CANMID_PDM, (void), ()) \
    X(Canlib_Init_power_status, CANMID_POWER, (void), ()) \
    X(EXFM_registChangePowerState, CANMID_EXFM_REGISTER, \
      (unsigned id, opaque_callback cb, unsigned flags), (id, cb, flags)) \
    X(EXFM_getPowerState, CANMID_EXFM_GET, (void *state), (state)) \
    X(Canlib_timerInit, CANMID_TIMER_INIT, (void), ()) \
    X(Canlib_timerThreadStart, CANMID_TIMER_START, (void), ()) \
    X(DU_reg_func_DiagMask, CANMID_DU_REGISTER, (unsigned id, opaque_callback cb), (id, cb)) \
    X(Canlib_diagInit, CANMID_DIAG, (void *ctx), (ctx)) \
    X(STC_Confirmed_Callback, CANMID_VP_REGISTER, (opaque_callback cb), (cb)) \
    X(Canlib_vpInit, CANMID_VP_INIT, (void), ()) \
    X(Canlib_Set_rcv_bit_mask, CANMID_MASK_INNER, \
      (int fd, int count, void *in, void *out), (fd, count, in, out)) \
    X(CANLIB_Set_rcv_bit_mask, CANMID_MASK, \
      (int fd, int count, void *in, void *out), (fd, count, in, out))

/* 17071 +0x6ade/+0x6b34. Only an actual EXFM_init on the calling
 * thread enables the more detailed library observations. */
#define EXFM_STEPS(X) \
    X(EXFMLibIoc_init_User_Obj, CANMID_EXFM_USER, (unsigned id), (id)) \
    X(EXFMLibIoc_syncfunc, CANMID_EXFM_SYNC, \
      (unsigned owner, unsigned method, int64_t size, void *request), \
      (owner, method, size, request))

/* 17071 +0xc19b/+0xd983/+0xd9b5. These APIs report through the final
 * environment parameter, not an integer return register. At +0xd9b5 the
 * last three arguments are the reply pointer, attributes and environment.
 * 17074 +0x5100 and +0x3c40 retain both sizes at full register width. */
#define IOC_STEPS(X) \
    X(IOC_ObjectGetSelf, CANMID_IOC_SELF, \
      (unsigned id, void *object, void *env), (id, object, env)) \
    X(IOC_Resolve, CANMID_IOC_RESOLVE, \
      (void *self, unsigned id, void *route, void *env), (self, id, route, env)) \
    X(IOC_FuncCall, CANMID_IOC_CALL, \
      (void *self, void *route, unsigned method, int64_t size, void *request, \
       int64_t capacity, void *reply, void *attributes, void *env), \
      (self, route, method, size, request, capacity, reply, attributes, env))

#define DECLARE(name, kind, params, args) static int (*next_##name) params;
CANMID_APIS(DECLARE)
EXFM_STEPS(DECLARE)
#undef DECLARE
static int (*next_EXFM_init)(unsigned);
#define DECLARE(name, kind, params, args) static void (*next_##name) params;
IOC_STEPS(DECLARE)
#undef DECLARE

__attribute__((constructor)) static void setup(void) {
    int saved = errno;
    int bound = 1;
    unsetenv("LD_PRELOAD");
#define BIND(name, kind, params, args) \
    next_##name = dlsym(RTLD_NEXT, #name); \
    if (!next_##name) bound = 0;
    CANMID_APIS(BIND)
    BIND(EXFM_init, CANMID_EXFM_INIT, (unsigned id), (id))
    EXFM_STEPS(BIND)
    IOC_STEPS(BIND)
#undef BIND
    output = open(CANMID_EVENTS_FILE, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (output >= 0) have_key = pthread_key_create(&scope_key, NULL) == 0;
    record(CANMID_BINDINGS, bound, 0);
    errno = saved;
}

/* A missing native symbol is an observer error, distinct from any stock
 * result. A missing event file only disables recording. */
#define OBSERVE(name, kind, params, args) \
    int name params { \
        int saved = errno; \
        int result; \
        int (*native) params = next_##name; \
        if (!native) native = dlsym(RTLD_NEXT, #name); \
        if (!native || native == name) { \
            record(kind, 0, ENOSYS); \
            errno = ENOSYS; \
            return -1; \
        } \
        if (kind == CANMID_INIT) record(CANMID_INIT_ENTER, 0, 0); \
        errno = saved; \
        result = native args; \
        record(kind, result, 0); \
        return result; \
    }
CANMID_APIS(OBSERVE)
#undef OBSERVE
#undef CANMID_APIS

/* A14 IOC environment. +0x73c0 clears the status. +0x2ba0 preserves
 * the first system error. Copy only the fixed status prefix. In particular
 * the reply buffer at 17071 +0xd9ca is read only by the stock library. */
static enum canmid_outcome ioc_status(enum canmid_event_type kind, const void *env) {
    struct {
        int64_t major, minor;
        uint32_t origin, site;
    } status;
    if (!env) return CM_NO_STATUS;
    memcpy(&status, env, sizeof(status));
    if (!status.major) return CM_OK;
    if (status.major != 2) return CM_OTHER;
    if (status.minor == 1) return CM_INVALID;
    if (kind == CANMID_IOC_SELF && status.minor == 8 &&
        status.origin == 0x2bd && status.site == 0xe8)
        return CM_SELF_MISSING;
    if (kind == CANMID_IOC_RESOLVE && status.minor == 12 && status.origin == 0x1f6) {
        /* +0x6c81 follows unsuccessful stat, mq_open and shm_open.
         * +0x6be4 follows a successful stat with an unsupported type. */
        if (status.site == 0x60) return CM_ROUTE_UNAVAILABLE;
        if (status.site == 0x74) return CM_ROUTE_KIND;
    }
    if (kind == CANMID_IOC_CALL) {
        if (status.origin == 0x2c2) return CM_SEND_FAILED;
        if (status.origin == 0x2c3 && status.site == 0x3cd && status.minor == 17)
            return CM_WAIT_FAILED;
        if (status.origin == 0x2c1) {
            /* select == 0 at +0x764c returns 2 via +0x77a0, then +0x7c11. */
            if (status.site == 0x2e3 && status.minor == 6) return CM_REPLY_TIMEOUT;
            if (status.site == 0x2ed && status.minor == 7) return CM_REPLY_OTHER;
            if (status.site == 0x278 && status.minor == 25) return CM_SEND_FAILED;
        }
    }
    return CM_SYSTEM;
}

struct init_measurements {
    unsigned attempt, count;
    struct canmid_timing rows[CANMID_END - CANMID_IOC_SELF];
};
static unsigned attempts;

static struct init_measurements *current_batch(void) {
    return have_key ? pthread_getspecific(scope_key) : NULL;
}

static unsigned take_attempt(void) {
    unsigned old;
    if (!have_key) return 0;
    do {
        old = __atomic_load_n(&attempts, __ATOMIC_RELAXED);
        if (old >= CANMID_INIT_LIMIT) return 0;
    } while (!__sync_bool_compare_and_swap(&attempts, old, old + 1));
    return old + 1;
}

static uint64_t monotonic_us(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return 0;
    return (uint64_t)t.tv_sec * 1000000 + (uint64_t)t.tv_nsec / 1000;
}

static enum canmid_outcome int_status(int result) {
    return result < 0 ? CM_NEGATIVE : result ? CM_POSITIVE : CM_OK;
}

static void measure(struct init_measurements *m, enum canmid_event_type kind,
                    enum canmid_outcome outcome, uint64_t begin, uint64_t end) {
    struct canmid_timing *item;
    if (!end || m->count >= sizeof(m->rows) / sizeof(m->rows[0])) return;
    item = &m->rows[m->count++];
    item->ms = (uint32_t)(end / 1000);
    item->type = kind;
    item->attempt = (uint16_t)m->attempt;
    item->outcome = (uint16_t)outcome;
    item->elapsed_us = !begin || end < begin || end - begin > INT32_MAX ?
                       -1 : (int32_t)(end - begin);
}

/* These bindings are all present on A14. A lookup failure belongs to
 * the observer and must never be reported as a native IOC outcome. */
#define GET_NATIVE(name, fail) \
    __typeof__(next_##name) native = next_##name; \
    if (!native) native = dlsym(RTLD_NEXT, #name); \
    if (!native || native == name) { \
        record(CANMID_BINDINGS, 0, ENOSYS); \
        errno = ENOSYS; \
        fail; \
    }

#define EXFM_STEP(name, kind, params, args) \
    int name params { \
        int saved = errno, result; \
        struct init_measurements *m = current_batch(); \
        uint64_t begin = m ? monotonic_us() : 0; \
        GET_NATIVE(name, return -1) \
        errno = saved; \
        result = native args; \
        if (m) { \
            saved = errno; \
            measure(m, kind, int_status(result), begin, monotonic_us()); \
            errno = saved; \
        } \
        return result; \
    }
EXFM_STEPS(EXFM_STEP)
#undef EXFM_STEP
#undef EXFM_STEPS

#define IOC_STEP(name, kind, params, args) \
    void name params { \
        int saved = errno; \
        struct init_measurements *m = current_batch(); \
        uint64_t begin = m ? monotonic_us() : 0; \
        GET_NATIVE(name, return) \
        errno = saved; \
        native args; \
        if (m) { \
            uint64_t end; \
            saved = errno; \
            end = monotonic_us(); \
            measure(m, kind, ioc_status(kind, env), begin, end); \
            errno = saved; \
        } \
    }
IOC_STEPS(IOC_STEP)
#undef IOC_STEP
#undef IOC_STEPS

/* A single append after each completed call keeps nested observations
 * out of the native IPC path. Timings include nested work. The original
 * entry marker is still visible while a call is in progress. */
int EXFM_init(unsigned id) {
    int saved = errno, result;
    struct init_measurements batch;
    struct init_measurements *prior = current_batch();
    uint64_t begin;
    GET_NATIVE(EXFM_init, return -1)
    record(CANMID_EXFM_ENTER, 0, 0);
    batch.attempt = prior ? 0 : take_attempt();
    batch.count = 0;
    if (batch.attempt && pthread_setspecific(scope_key, &batch) != 0) batch.attempt = 0;
    begin = batch.attempt ? monotonic_us() : 0;
    errno = saved;
    result = native(id);
    saved = errno;
    if (batch.attempt) {
        measure(&batch, CANMID_EXFM_TOTAL, int_status(result), begin, monotonic_us());
        pthread_setspecific(scope_key, NULL);
        if (batch.count)
            append_events(batch.rows, batch.count * sizeof(batch.rows[0]));
    }
    record(CANMID_EXFM_INIT, result, 0);
    errno = saved;
    return result;
}
#undef GET_NATIVE
