/* TG1CMM160 carplay_ps only. Never drive USB role switching or emulate a
 * factory session event. The wireless owner supplies a verified receiver lease.
 * libcm and composite callbacks remain owned and dispatched by the factory. */
#define _GNU_SOURCE
#include "handover.h"
#include "consent.h"
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

#define HO_EXPORT __attribute__((visibility("default")))
#define HO_STATE                                                                                   \
    "_ZN8nativesc7carplay21CarPlayServiceService19_State_NotificationclERKNS_"                     \
    "14carplayservice15ConnectionStateERKNS3_14TelephonyStateERKNS3_"                              \
    "21VoiceRecognitionStateERKNS3_15NavigationStateE"
#define HO_DATA "_ZN16CCarplayDataInfo11GetInstanceEv"
#define HO_LISTENER "_ZN23CCarplayControlListener11GetInstanceEv"
#define HO_GET "_ZN16CCarplayDataInfo15GetCarplayStateEP14E_ACTIVE_STATES1_S1_S1_"
#define HO_SET "_ZN16CCarplayDataInfo15SetCarplayStateE14E_ACTIVE_STATES0_S0_S0_"
#define HO_NOTIFY "_ZN23CCarplayControlListener18NotifyCarplayStateE14E_ACTIVE_STATES0_S0_S0_"
#define HO_USB "_ZN23CCarPlayUsbStateMachine11GetInstanceEv"
#define HO_READ "_ZN20CCarplayStateMachine8GetStateEv"
typedef void (*connection_cb)(uint8_t, void *);
typedef void (*session_cb)(uint8_t, uint16_t, uint16_t, void *);
struct cm_table {
    connection_cb connected;
    void (*role)(int), (*control)(int);
};
_Static_assert(sizeof(struct cm_table) == 24, "A14 CM callback table");
typedef void *(*instance_fn)(void);
typedef void (*read_fn)(void *, int *, int *, int *, int *);
typedef void (*write_fn)(void *, int, int, int, int);
typedef int (*publish_fn)(void *, int, int, int, int);
typedef int (*machine_fn)(void *);
static struct {
    instance_fn data, listener, usb;
    read_fn get;
    write_fn set;
    publish_fn publish;
    machine_fn state;
} api;
static pthread_once_t initialized = PTHREAD_ONCE_INIT;
static int signal_fd = -1;
static void screen_symbols(void);
static void initialize(void)
{
    screen_symbols();
    api.data = dlsym(RTLD_DEFAULT, HO_DATA);
    api.listener = dlsym(RTLD_DEFAULT, HO_LISTENER);
    api.usb = dlsym(RTLD_DEFAULT, HO_USB);
    api.get = dlsym(RTLD_DEFAULT, HO_GET);
    api.set = dlsym(RTLD_DEFAULT, HO_SET);
    api.publish = dlsym(RTLD_DEFAULT, HO_NOTIFY);
    api.state = dlsym(RTLD_DEFAULT, HO_READ);
    if (api.data && api.listener && api.usb && api.get && api.set && api.publish && api.state)
        signal_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
}
int gr86_handover_fd(void)
{
    pthread_once(&initialized, initialize);
    return signal_fd;
}
static void changed(void)
{
    int saved = errno, fd = gr86_handover_fd();
    uint64_t one = 1;
    if (fd >= 0)
        while (write(fd, &one, sizeof one) < 0 && errno == EINTR) {
        }
    errno = saved;
}

static _Atomic(connection_cb) cm_original;
static _Atomic(session_cb) session_original;
static atomic_bool cm_live, control_live, list_known, usb_candidate, wired;
static atomic_uint_fast64_t owner;
#include "screen.inc"
#include "usb_takeover.inc"
/* Serialize a wired takeover with the check/write pair of a wireless EOF.
 * No original composite callback or socket wait runs under this mutex. */
static pthread_mutex_t transition_lock = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local bool publishing, published;

bool gr86_handover_attached(void)
{
    return gr86_handover_fd() >= 0 && cm_live && control_live && list_known;
}

/* 0x5a2730 SetConnectedCarplayList. Match only the two discriminator
 * values accepted by this consumer. Do not compare with SPNM prot. */
static void connected(uint8_t count, void *list)
{
    connection_cb original = atomic_load(&cm_original);
    bool occupied = false;
    for (unsigned i = 0; list && i < count; i++) {
        uint32_t kind;
        memcpy(&kind, (const unsigned char *)list + i * 0xa4 + 0x94, sizeof kind);
        if (kind == 0 || kind == 5) {
            occupied = true;
            break;
        }
    }
    if (!list && count)
        list_known = false;
    if (occupied)
        usb_candidate = true;
    if (occupied || !list_known)
        screen_event(0);
    if (count == 1 && list) {
        uint32_t kind;
        memcpy(&kind, (unsigned char *)list + 0x94, 4);
        if (!kind)
            gr86_share_usb(list);
    }
    original(count, list);
    /* Never release a pending wireless setup ahead of stock dispatch. */
    usb_candidate = occupied;
    list_known = !count || list != NULL;
    changed();
}

HO_EXPORT int libcm_init(int client, int mask, struct cm_table *table)
{
    int (*next)(int, int, struct cm_table *) = dlsym(RTLD_NEXT, "libcm_init");
    if (!next)
        return -1;
    if (client != 1 || mask != 7 || !table || !table->connected || gr86_handover_fd() < 0)
        return next(client, mask, table);
    /* The A14 library copies all three slots at 0x301ba021af..0x301ba02218. */
    struct cm_table wrapped = *table;
    cm_live = false;
    screen_event(0);
    list_known = false;
    cm_original = table->connected;
    wrapped.connected = connected;
    int result = next(client, mask, &wrapped);
    cm_live = result == 0;
    changed();
    return result;
}
HO_EXPORT int libcm_exit(int client)
{
    int (*next)(int) = dlsym(RTLD_NEXT, "libcm_exit");
    if (client == 1) {
        cm_live = false;
        screen_event(0);
        list_known = false;
        changed();
    }
    return next ? next(client) : -1;
}

/* In stock dispatch E12 reaches OnSessionStart only in S6. S7 is
 * established USB. A generic 4004 in S51 or another idle state cannot
 * activate Home. The CM list alone cannot evict a running receiver. */
static void session(uint8_t op, uint16_t event, uint16_t n, void *data)
{
    session_cb original = atomic_load(&session_original);
    if (event == 0x4004 && control_live) {
        void *usb = api.usb();
        int state = usb ? api.state(usb) : -1;
        if (state == 6 || state == 7) {
            pthread_mutex_lock(&transition_lock);
            wired = true;
            owner = 0; /* current connected state now belongs to stock */
            pthread_mutex_unlock(&transition_lock);
        }
    }
    bool tracked = event == 0x4004 || event == 0x4005 || event == 0x4001 || event == 0x3001 ||
                   event == 0x3002 || event == 0x4008;
    if (tracked)
        screen_event(op == 2 && !n && control_live && !wired && !usb_candidate ? event : 0);
    original(op, event, n, data);
    if (event == 0x4005)
        wired = false;
    if (tracked)
        changed();
}
HO_EXPORT int carPlayControlInit(int module, session_cb *callback)
{
    int (*next)(int, session_cb *) = dlsym(RTLD_NEXT, "carPlayControlInit");
    if (!next)
        return -1;
    if (module != 2 || !callback || !*callback || gr86_handover_fd() < 0)
        return next(module, callback);
    screen_event(0);
    session_original = *callback;
    session_cb wrapped = session;
    int result = next(module, &wrapped);
    control_live = result == 0;
    changed();
    return result;
}
HO_EXPORT int carPlayControlFinish(int module)
{
    int (*next)(int) = dlsym(RTLD_NEXT, "carPlayControlFinish");
    if (module == 2) {
        control_live = false;
        screen_event(0);
        owner = 0;
        wired = false;
        changed();
    }
    return next ? next(module) : -1;
}

/* E13 and CM removal enqueue async stock events. Wake again when stock
 * has actually committed the disconnected state, even if E13 came first.
 * Observe only. Preserve the original service return value. */
HO_EXPORT bool gr86_state_notify(void *, const int *, const int *, const int *,
                                 const int *) __asm__(HO_STATE);
bool gr86_state_notify(void *self, const int *connection, const int *phone, const int *voice,
                       const int *nav)
{
    __typeof__(&gr86_state_notify) next = dlsym(RTLD_NEXT, HO_STATE);
    if (!next)
        return false;
    bool result = next(self, connection, phone, voice, nav);
    if (publishing)
        published = result;
    else if (connection) {
        if (*connection == 0) {
            wired = false;
            owner = 0;
        }
        changed();
    }
    return result;
}
struct snapshot {
    void *data, *listener;
    int on, phone, voice, nav;
};
static bool read_ui(struct snapshot *s)
{
    if (gr86_handover_fd() < 0 || !control_live)
        return false;
    s->data = api.data();
    s->listener = api.listener();
    if (!s->data || !s->listener)
        return false;
    api.get(s->data, &s->on, &s->phone, &s->voice, &s->nav);
    return s->on == 0 || s->on == 1;
}
static bool transition(const struct snapshot *s, int on)
{
    api.set(s->data, on, s->phone, s->voice, s->nav);
    /* CCarplayCombination returns zero even on a failed bus update.
     * Track the synchronous _State_Notification return at 0x4d1df3. */
    published = false;
    publishing = true;
    int result = api.publish(s->listener, on, s->phone, s->voice, s->nav);
    publishing = false;
    return result == 0 && published;
}
bool gr86_handover_preempted(uint64_t generation)
{
    /* A CM list change alone never evicts a running receiver. A lost
     * generation also catches a wired start+end coalesced into one wake. */
    return wired || (generation && (generation != owner || generation == usb_request));
}
bool gr86_handover_clear(void)
{
    if (!gr86_handover_attached() || wired)
        return false;
    if (owner)
        return owner != usb_request;
    struct snapshot s = {0};
    return !usb_candidate && read_ui(&s) && s.on == 0 && !wired && !usb_candidate;
}
bool gr86_handover_can_prompt(void)
{
    return !usb_candidate && !owner && gr86_handover_clear() && !owner && !usb_candidate;
}
static void release_home(uint64_t generation);
bool gr86_handover_ready(void)
{
    int fd = gr86_handover_fd();
    uint64_t count;
    if (fd < 0)
        return false;
    while (read(fd, &count, sizeof count) < 0 && errno == EINTR) {
    }
    /* Detach can precede stock's session notification. Release only a
     * pending transfer. USB START and the native failure callback already
     * take ownership of the published state and clear owner. */
    pthread_mutex_lock(&transition_lock);
    uint64_t prior = owner;
    if (prior && prior == usb_request && (!usb_candidate || !gr86_handover_attached()))
        release_home(prior);
    pthread_mutex_unlock(&transition_lock);
    return gr86_handover_clear();
}
static void release_home(uint64_t generation)
{
    if (!generation || generation != owner)
        return;
    screen_event(0);
    struct snapshot s = {0};
    if (read_ui(&s) && s.on == 1 && !wired && generation == owner)
        (void)transition(&s, 0);
    owner = 0;
}
bool gr86_handover_start(uint64_t generation)
{
    if (!generation || !gr86_handover_attached() || wired)
        return false;
    pthread_mutex_lock(&transition_lock);
    struct snapshot s = {0};
    if (!owner && !usb_candidate && read_ui(&s) && s.on == 0 && !usb_candidate && !wired &&
        gr86_handover_attached()) {
        owner = generation;
        if (!transition(&s, 1))
            release_home(generation);
    }
    bool accepted = !wired && owner == generation;
    pthread_mutex_unlock(&transition_lock);
    return accepted;
}
void gr86_handover_end(uint64_t generation)
{
    pthread_mutex_lock(&transition_lock);
    /* The worker closes the wireless media lease immediately. While CM is
     * establishing the new session, avoid our own redundant OFF then ON.
     * Never suppress the factory S6 timeout, disconnect or screen events. */
    if (generation && generation == owner && generation == usb_request && usb_candidate && !wired &&
        gr86_handover_attached())
        screen_event(0);
    else
        release_home(generation);
    pthread_mutex_unlock(&transition_lock);
}
