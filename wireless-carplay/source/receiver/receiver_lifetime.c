#define _GNU_SOURCE
#include "receiver_lifetime.h"
#include "display_name.h"
#include <dlfcn.h>
#include <errno.h>
#include <net/if.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#define PUBLIC __attribute__((visibility("default")))
#include "audio.inc"

typedef void (*callback)(void *, void *);
typedef struct {
    void *context;
    void *other;
    void *initialized;
    callback finalized, started;
    void *rest[7];
} delegate;
typedef struct {
    unsigned char prefix[52];
    char interface[17];
    unsigned char suffix[11];
} parameters;
_Static_assert(sizeof(delegate) == 96 && sizeof(parameters) == 80, "A14 ABI");
typedef struct {
    void *session;
    uint64_t id;
    uint32_t index, transport;
    char name[128];
    callback start, final;
    bool published, started, finalized, constructing, suppressed, create_notified;
} record;
typedef struct pending {
    struct pending *previous;
    uint32_t index, transport;
    void *session;
    uint64_t id;
    char name[128];
} pending;

/* A14 b19bc7d3 (pinned by verify-vehicle-abi.sh). Both factory snprintf
 * calls target control+0xc0. Only follow the synchronous native SETUP graph
 * during Create. No pointer from it survives the call. */
static void observe_setup(pending *p, const parameters *in)
{
    if (!in || in->suffix[0] != 1)
        return;
    memcpy(&p->transport, in->prefix + 8, 4);
    if (p->transport != 2)
        return;
    const unsigned char *ctrl, *http;
    memcpy(&ctrl, in->suffix + 3, sizeof ctrl);
    if (!ctrl)
        return;
    memcpy(&http, ctrl + 8, sizeof http);
    if (!http)
        return;
    const void *peer;
    memcpy(&peer, in->prefix + 16, sizeof peer);
    if (peer != http + 0xf8)
        return;
    uint32_t index, type;
    memcpy(&index, http + 0x98, 4);
    memcpy(&type, http + 0xb8, 4);
    const char *name = (const char *)ctrl + 0xc0;
    if (type != 2 || !index || memcmp(name, "wlanCP", 6) || name[14] ||
        memcmp(name, http + 0x84, 15) || (in->interface[0] && memcmp(in->interface, name, 15)))
        return;
    for (int i = 6; i < 14; i++)
        if (!(name[i] >= '0' && name[i] <= '9') && !(name[i] >= 'a' && name[i] <= 'f'))
            return;
    if (if_nametoindex(name) != index)
        return;
    p->index = index;
    const char *label = (const char *)ctrl + 0x2e;
    if (gr86_displayable(label))
        memcpy(p->name, label, strlen(label) + 1);
}
static _Thread_local pending *creating;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static record records[32];
static uint64_t next_id;
static gr86_receiver_sink sink;
static void *sink_context;
PUBLIC bool gr86_receiver_lifetime_is_live(uint64_t id)
{
    int saved = errno;
    bool live = false;
    pthread_mutex_lock(&lock);
    for (unsigned i = 0; i < 32; i++)
        if (records[i].id == id && records[i].session) {
            live = records[i].published && !records[i].finalized && !records[i].suppressed;
            break;
        }
    pthread_mutex_unlock(&lock);
    errno = saved;
    return live;
}

PUBLIC void gr86_receiver_lifetime_set_sink(gr86_receiver_sink fn, void *ctx)
{
    int e = errno;
    pthread_mutex_lock(&lock);
    sink = fn;
    sink_context = ctx;
    pthread_mutex_unlock(&lock);
    errno = e;
}
static record *find(void *s)
{
    for (unsigned i = 0; i < 32; i++)
        if (records[i].session == s)
            return &records[i];
    return NULL;
}
static void emit(record r, gr86_receiver_event_kind kind)
{
    pthread_mutex_lock(&lock);
    gr86_receiver_sink fn = sink;
    void *ctx = sink_context;
    pthread_mutex_unlock(&lock);
    gr86_receiver_event ev = {kind, r.id, r.index, r.transport, {0}};
    if (kind == GR86_RECEIVER_START)
        memcpy(ev.name, r.name, sizeof ev.name);
    if (fn)
        fn(&ev, ctx);
}
static void started(void *s, void *context)
{
    int incoming = errno;
    record copy = {0};
    bool notify = false;
    pthread_mutex_lock(&lock);
    record *r = find(s);
    if (r) {
        copy = *r;
        notify = r->published && !r->started && !r->finalized;
        if (r->constructing)
            r->suppressed = true;
        r->started = true;
    }
    pthread_mutex_unlock(&lock);
    /* Emit before stock Started can request normal setup-route withdrawal.
     * Owner acceptance/acknowledgement is an integration obligation. */
    if (notify) {
        /* Publication can overlap an in-flight CREATE sink. Ensure this
         * thread delivers an idempotent CREATE before START and before the
         * original callback can withdraw setup. Never wait for another sink
         * thread while holding the observer lock. */
        if (!copy.create_notified)
            emit(copy, GR86_RECEIVER_CREATE);
        emit(copy, GR86_RECEIVER_START);
    }
    errno = incoming;
    if (copy.start)
        copy.start(s, context);
}
static void finalized(void *s, void *context)
{
    int incoming = errno;
    record copy = {0};
    bool notify = false;
    pthread_mutex_lock(&lock);
    record *r = find(s);
    if (r) {
        copy = *r;
        notify = r->published && !r->finalized;
        r->finalized = true;
    }
    pthread_mutex_unlock(&lock);
    errno = incoming;
    if (copy.final)
        copy.final(s, context);
    int outgoing = errno;
    if (notify)
        emit(copy, GR86_RECEIVER_FINALIZED);
    pthread_mutex_lock(&lock);
    r = find(s);
    if (r && r->id == copy.id && !r->constructing)
        memset(r, 0, sizeof *r);
    pthread_mutex_unlock(&lock);
    errno = outgoing;
}
PUBLIC void AirPlayReceiverSessionSetDelegate(void *s, const delegate *d)
{
    int incoming = errno;
    typedef void (*fn)(void *, const delegate *);
    fn original = (fn)dlsym(RTLD_NEXT, "AirPlayReceiverSessionSetDelegate");
    if (!original) {
        errno = incoming;
        return;
    }
    delegate replacement;
    const delegate *selected = d;
    record lost = {0};
    pthread_mutex_lock(&lock);
    record *r = s ? find(s) : NULL;
    /* Removing either lifecycle callback retires observation, not the native
     * session. Forward the requested delegate exactly and report LOST. */
    bool observable = d && d->started && d->finalized;
    if (r && !observable) {
        if (d) {
            replacement = *d;
            if (d->started == started)
                replacement.started = r->start;
            if (d->finalized == finalized)
                replacement.finalized = r->final;
            selected = &replacement;
        }
        if (r->published && !r->finalized)
            lost = *r;
        memset(r, 0, sizeof *r);
        r = NULL;
    }
    if (!r && s && observable && creating && creating->index && !creating->session &&
        next_id != UINT64_MAX) {
        for (unsigned i = 0; i < 32; i++)
            if (!records[i].session) {
                r = &records[i];
                *r = (record){.session = s,
                              .id = ++next_id,
                              .index = creating->index,
                              .transport = creating->transport,
                              .constructing = true};
                memcpy(r->name, creating->name, sizeof r->name);
                creating->session = s;
                creating->id = r->id;
                break;
            }
    }
    if (r && d && !r->finalized) {
        replacement = *d;
        if (d->started != started)
            r->start = d->started;
        if (d->finalized != finalized)
            r->final = d->finalized;
        replacement.started = started;
        replacement.finalized = finalized;
        selected = &replacement;
    }
    pthread_mutex_unlock(&lock);
    errno = incoming;
    original(s, selected);
    int outgoing = errno;
    if (lost.id)
        emit(lost, GR86_RECEIVER_LOST);
    errno = outgoing;
}
PUBLIC int AirPlayReceiverSessionCreate(void **out, const parameters *in)
{
    int incoming = errno;
    typedef int (*fn)(void **, const parameters *);
    fn original = (fn)dlsym(RTLD_NEXT, "AirPlayReceiverSessionCreate");
    if (!original) {
        errno = ENOSYS;
        return -1;
    }
    pending p = {.previous = creating};
    observe_setup(&p, in);
    /* A14 also passes +52 to Screen_SetIFName during Create. Repair only a
     * verified empty field on a synchronous copy. Never mutate stock memory. */
    _Alignas(8) parameters setup;
    if (p.index && !in->interface[0]) {
        const unsigned char *ctrl;
        memcpy(&ctrl, in->suffix + 3, sizeof ctrl);
        setup = *in;
        memcpy(setup.interface, ctrl + 0xc0, 15);
        in = &setup;
    }
    creating = &p;
    errno = incoming;
    int result = original(out, in);
    int outgoing = errno;
    creating = p.previous;
    record copy = {0};
    bool publish = false;
    pthread_mutex_lock(&lock);
    record *r = p.session ? find(p.session) : NULL;
    if (r && r->id == p.id) {
        r->constructing = false;
        if (!result && out && *out == p.session && !r->finalized) {
            /* Native A14 starts after Create. An unexpected early Started
             * cannot acquire a resource hold before its original callback;
             * suppress observation but retain callbacks until Finalized. */
            if (!r->suppressed) {
                r->published = true;
                copy = *r;
                publish = true;
            }
        } else
            memset(r, 0, sizeof *r);
    }
    pthread_mutex_unlock(&lock);
    if (publish) {
        emit(copy, GR86_RECEIVER_CREATE);
        /* CREATE sinks may reenter stock dispatch and retire/remove the
         * delegate. Never publish the earlier deferred START afterward. */
        pthread_mutex_lock(&lock);
        r = find(copy.session);
        bool live = r && r->id == copy.id && r->published && !r->finalized;
        if (live)
            r->create_notified = true;
        pthread_mutex_unlock(&lock);
        if (copy.started && live)
            emit(copy, GR86_RECEIVER_START);
    }
    errno = outgoing;
    return result;
}
