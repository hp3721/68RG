/* A14 carplay_ps only. Boot verification checks both ABI providers.
 * No event posted to USB, connection manager or the factory role-switch path.
 * The stock presenter echoes carPlayId from DeviceConnectionNotify. A new opaque
 * ID for every prompt makes a delayed click distinguishable from a later route. */
#define _GNU_SOURCE
#include "consent.h"
#include "handover.h"
#include <sys/eventfd.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include "consent_store.h"

#define SERVICE "_ZN8nativesc7carplay21CarPlayServiceService"
#define CONTROL "_ZN23CCarplayControlListener"
#define DATA "_ZN16CCarplayDataInfo"
#define LIST                                                                                       \
    SERVICE "25_CarPlaySettingInfoNotifyclERKNS_14carplayservice27_CarPlaySettingInfoNotify_tE"
#define EXPORT __attribute__((visibility("default")))
#define OPNAME(id) SERVICE id "9OnMessageEPN2sc14_UserEventTypeE"
#define REPLY(id) SERVICE id "5ReplyEiRKNS_14carplayservice17RC_CarPlaySettingE"
#define SET "18_SetCarPlaySetting"
#define DROP "21_DeleteCarPlaySetting"
#define OPEN "22_DisplayCarPlaySetting"
#define CANCEL "21_CancelCarPlaySetting"
enum action { OPENED, ANSWER, DISMISS, REMOVE };
enum { WIRELESS_MARKER = 0x5731, WIRELESS_MODEL = 0x4331 };
/* libstdc++ C++11 short string and IDL layouts on the pinned x86-64 image.
 * All borrowed strings are valid for the synchronous const-reference call only. */
struct str {
    char *p;
    size_t len;
    char local[16];
};
struct identity {
    uint32_t type, model;
    struct str serial;
};
struct row {
    struct identity id;
    struct str name;
    uint8_t use, skip;
};
struct list {
    struct row *first, *last, *cap;
};
struct choice {
    struct identity id;
    uint8_t use, skip;
};
_Static_assert(sizeof(struct row) == 0x50 && offsetof(struct row, use) == 0x48 &&
                   offsetof(struct choice, use) == 0x28 && sizeof(struct identity) == 40,
               "A14 IDL");
static void short_string(struct str *s, const char *text)
{
    s->p = s->local;
    s->len = strnlen(text, 15);
    memcpy(s->local, text, s->len);
    s->local[s->len] = 0;
}
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int bell = -1;
static struct {
    uint64_t token;
    uint8_t address[6];
    char key[16];
    char phone[41];
    bool displayed, prompt, cold_display, answered;
    int result;
} request;
/* A14 GetRegisteredBtDeviceList copies 0x694 bytes under its own mutex.
 * UpdateRegisteredBtDeviceListInfo writes name and address at +0x10/+0x110
 * within each entry (0x4de4a9 and 0x4de4c0). */
struct bt_row {
    uint32_t fields[4];
    char name[256], address[64];
};
struct bt_list {
    uint32_t count;
    struct bt_row rows[5];
};
_Static_assert(sizeof(struct bt_list) == 0x694 && sizeof(struct bt_row) == 0x150 &&
                   offsetof(struct bt_row, address) == 0x110,
               "A14 BT list");
static struct api {
    void (*get_bt)(void *, struct bt_list *);
    void *(*listener)(void), *(*data)(void);
    int (*device)(void *, uint32_t, uint32_t, struct str *);
    bool (*get_device)(void *, struct identity *);
    int (*mode)(void *, int, int, int);
    int (*selection)(void *, int);
    void (*get_ons)(void *, bool *);
    void (*set_ons)(void *, bool);
    void (*get_rows)(void *, struct list *);
    void (*release)(void *);
    int (*reply_id)(void *, const char *);
    void *service;
} api;

static bool symbols(void)
{
    if (api.service)
        return true;
    struct api a = {
        .listener = dlsym(RTLD_DEFAULT, CONTROL "11GetInstanceEv"),
        .data = dlsym(RTLD_DEFAULT, DATA "11GetInstanceEv"),
        .device = dlsym(
            RTLD_DEFAULT, CONTROL
            "22NotifyDeviceConnectionEjjNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE"),
        .get_device =
            dlsym(RTLD_DEFAULT, SERVICE "30_CarPlayDeviceConnectionNotify12GetcarPlayIdERNS_"
                                        "14carplayservice18_CarPlayDeviceId_tE"),
        .mode = dlsym(RTLD_DEFAULT, CONTROL "17NotifyModeRequestEiN8nativesc19modemediatorservice12"
                                            "ModeKindTypeENS1_11RequestTypeE"),
        .selection =
            dlsym(RTLD_DEFAULT, CONTROL
                  "22NotifyCarplayUseSelectEN8nativesc14carplayservice17CpUseSelectResultE"),
        .get_ons = dlsym(RTLD_DEFAULT, DATA "20GetRequestCarplayOnsERb"),
        .set_ons = dlsym(RTLD_DEFAULT, DATA "20SetRequestCarplayOnsEb"),
        .get_bt =
            dlsym(RTLD_DEFAULT, DATA "25GetRegisteredBtDeviceListER27S_REGISTERED_BT_DEVICE_LIST"),
        .get_rows = dlsym(
            RTLD_DEFAULT,
            DATA "19GetDeviceInfoForIDLEPN8nativesc14carplayservice27_CarPlaySettingInfoNotify_tE"),
        .release = dlsym(RTLD_DEFAULT, "_ZdlPv"),
        .reply_id =
            dlsym(RTLD_DEFAULT, "_ZN2sc26ServiceFacadeEventListener19ServiceName2ReplyIdEPKc"),
        .service = dlsym(RTLD_DEFAULT, "carplayservice_")};
    if (!a.listener || !a.data || !a.device || !a.get_device || !a.mode || !a.selection ||
        !a.get_ons || !a.set_ons || !a.get_rows || !a.release || !a.reply_id || !a.service)
        return false;
    api = a;
    return true;
}
/* Read back the current factory property before acting on the matching
 * wireless screen. An intervening wired notification owns that screen. */
static bool owns_prompt(const char key[16])
{
    struct identity current = {0};
    short_string(&current.serial, "");
    bool match = api.get_device((char *)api.service + 0x200, &current) &&
                 current.type == WIRELESS_MARKER && current.model == WIRELESS_MODEL &&
                 current.serial.len == 15 && !memcmp(current.serial.p, key, 15);
    if (current.serial.p != current.serial.local)
        api.release(current.serial.p);
    return match;
}
static void notify(void)
{
    uint64_t n = 1;
    if (bell >= 0)
        while (write(bell, &n, sizeof n) < 0 && errno == EINTR) {
        }
}
int gr86_consent_fd(void)
{
    pthread_mutex_lock(&lock);
    if (bell < 0)
        bell = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    int fd = bell;
    pthread_mutex_unlock(&lock);
    return fd;
}

static bool usb_id(char out[41], const struct identity *id)
{
    return (id->type != WIRELESS_MARKER || id->model != WIRELESS_MODEL) && id->serial.p &&
           id->serial.len <= 40 && gr86_phone_id(out, id->serial.p, id->serial.len);
}

/* Preserve each factory row, including its native key and settings. A phone
 * name or a Bluetooth address alone cannot identify a factory USB row. */
typedef bool (*publish_fn)(void *, const struct list *);
EXPORT bool gr86_publish(void *, const struct list *) __asm__(LIST);
EXPORT bool gr86_publish(void *self, const struct list *stock)
{
    publish_fn original = dlsym(RTLD_NEXT, LIST);
    if (!original)
        return false;
    size_t n = stock && stock->first ? (size_t)(stock->last - stock->first) : 0;
    if (!stock || n > LIMIT)
        return original(self, stock);
    struct row tmp[2 * LIMIT] = {0};
    if (n)
        memcpy(tmp, stock->first, n * sizeof *tmp);
    char labels[LIMIT][128];
    char wired[LIMIT][41] = {0};
    size_t count = 0;
    for (size_t i = 0; i < n; i++)
        if (usb_id(wired[count], &tmp[i].id))
            count++;
    pthread_mutex_lock(&lock);
    if (load_store())
        for (int j = 0; j < LIMIT; j++) {
            const struct record *r = &records.rows[j];
            if (!r->key[0])
                continue;
            size_t i = 0;
            while (i < count && strcmp(wired[i], r->phone))
                i++;
            if (i < count)
                continue;
            struct row *next = &tmp[n++];
            next->id.type = WIRELESS_MARKER;
            next->id.model = WIRELESS_MODEL;
            short_string(&next->id.serial, r->key);
            char label[16];
            snprintf(label, sizeof label, "iPhone WiFi %u", (unsigned)j + 1);
            if (!read_label(r->key, labels[j]))
                short_string(&next->name, label);
            else if (strlen(labels[j]) < 16)
                short_string(&next->name, labels[j]);
            else {
                next->name.p = labels[j];
                next->name.len = strlen(labels[j]);
                size_t capacity = sizeof labels[j] - 1;
                memcpy(next->name.local, &capacity, sizeof capacity);
            }
            next->use = r->allow;
            next->skip = r->skip;
        }
    pthread_mutex_unlock(&lock);
    struct list merged = {tmp, tmp + n, tmp + n};
    return original(self, &merged);
}
static void refresh(void)
{
    void *data = api.data();
    if (!data)
        return;
    struct list rows = {0};
    api.get_rows(data, &rows);
    gr86_publish((char *)api.service + 0x248, &rows);
    for (struct row *p = rows.first; p != rows.last; p++) {
        if (p->id.serial.p != p->id.serial.local)
            api.release(p->id.serial.p);
        if (p->name.p != p->name.local)
            api.release(p->name.p);
    }
    if (rows.first)
        api.release(rows.first);
}

/* UI worker only. Do not hold the consent lock across a factory call.
 * A missing getter, stale route or ambiguous snapshot cannot select a name. */
static bool bluetooth_name(const uint8_t peer[6], char out[128])
{
    if (!api.get_bt || !memcmp(peer, (uint8_t[6]){255, 255, 255, 255, 255, 255}, 6))
        return false;
    void *data = api.data();
    if (!data)
        return false;
    struct bt_list list = {0};
    api.get_bt(data, &list);
    if (list.count > 5)
        return false;
    char address[13];
    for (unsigned j = 0; j < 6; j++)
        snprintf(address + 2 * j, 3, "%02X", peer[j]);
    const char *match = NULL;
    for (unsigned j = 0; j < list.count; j++) {
        const struct bt_row *row = &list.rows[j];
        if (row->address[12] || strncasecmp(row->address, address, 12))
            continue;
        if (match)
            return false;
        match = row->name;
    }
    if (!match || !gr86_displayable(match))
        return false;
    strcpy(out, match);
    return true;
}
void gr86_consent_name(uint64_t token, const char fallback[128])
{
    uint8_t peer[6];
    pthread_mutex_lock(&lock);
    bool allowed = token && request.token == token && request.result == 1;
    if (allowed)
        memcpy(peer, request.address, 6);
    pthread_mutex_unlock(&lock);
    if (!allowed)
        return;

    char label[128] = {0};
    const char *name = bluetooth_name(peer, label) ? label : fallback;
    if (!name || !gr86_displayable(name))
        return;
    bool changed = false;
    pthread_mutex_lock(&lock);
    if (request.token == token && request.result == 1 && !memcmp(peer, request.address, 6) &&
        load_store()) {
        int i = by_address(peer);
        if (i >= 0 && records.rows[i].allow)
            changed = save_label(records.rows[i].key, name);
    }
    pthread_mutex_unlock(&lock);
    if (changed)
        refresh();
}

static bool prompt_id(char out[16]);
#include "shared_phone.inc"

/* Can arrive before the driver answers or after a remembered choice. Never
 * inherit another Bluetooth peer's permission from a USB identifier. */
void gr86_consent_bind(uint64_t token, const char id[41])
{
    if (!token || !normalized(id))
        return;
    bool updated = false;
    bool saved = remembered_usb(id);
    char hide[16] = {0};
    pthread_mutex_lock(&lock);
    if (request.token == token && !request.phone[0] && load_store()) {
        int index = by_address(request.address);
        int prior = by_phone(id);
        if (saved && import_usb(id)) {
            if (request.prompt)
                memcpy(hide, request.key, 16);
            request.prompt = false;
            updated = true;
            notify();
        } else if (index >= 0 && records.rows[index].phone[0] && index != prior) {
            /* Address reuse is not proof of identity. */
            request.result = -2;
            notify();
        } else {
            strcpy(request.phone, id);
            if (index >= 0 && prior != index) {
                struct catalog next = records;
                if (prior >= 0 && !request.answered) {
                    /* A remembered choice cannot move to a new peer. Keep
                     * the original binding until a fresh driver decision. */
                    if (!request.prompt) {
                        request.result = -2;
                        notify();
                        memset(&next.rows[index], 0, sizeof next.rows[index]);
                        updated = commit(&next);
                        if (!updated)
                            revocation_failed = true;
                    }
                } else {
                    if (prior >= 0)
                        memset(&next.rows[prior], 0, sizeof next.rows[prior]);
                    strcpy(next.rows[index].phone, id);
                    updated = commit(&next);
                    if (!updated && prior >= 0) {
                        request.result = -2;
                        revocation_failed = true;
                        notify();
                    }
                }
            }
        }
    }
    pthread_mutex_unlock(&lock);
    if (hide[0] && owns_prompt(hide)) {
        void *data = api.data(), *listener = api.listener();
        if (data)
            api.set_ons(data, false);
        if (listener)
            (void)api.mode(listener, 91, 1, 1);
    }
    if (updated)
        refresh();
}

/* Called with lock held. Prompt identities and saved-list identities are
 * disjoint. A settings edit cannot authorize a pending route. */
static int apply_event(enum action action, const char key[16], uint8_t use, uint8_t skip,
                       bool may_prompt, bool *changed, bool *finished)
{
    if (!load_store() || use > 1 || skip > 1)
        return 2;
    struct catalog next = records;
    bool prompt = key[0] == 'P';
    int index;
    if (prompt) {
        if (!request.token || !request.prompt || request.result || memcmp(request.key, key, 16) ||
            !may_prompt)
            return 2;
        if (action == OPENED) {
            request.displayed = true;
            return 0;
        }
        if (action == DISMISS) {
            request.result = -1;
            *finished = true;
            return 0;
        }
        if (action != ANSWER || (!request.displayed && !request.cold_display))
            return 2;
        /* Exact current key and ownership were checked above. */
        request.displayed = true;
        *finished = true;
        request.result = -2;
        index = by_address(request.address);
        int prior = by_phone(request.phone);
        /* A verified device changing BT address gets a fresh choice and
         * key. Retire the previous binding only with that same commit. */
        if (prior >= 0 && prior != index)
            memset(&next.rows[prior], 0, sizeof next.rows[prior]);
        if (index < 0) {
            for (index = 0; index < LIMIT && next.rows[index].key[0]; index++) {
            }
            if (index == LIMIT)
                return 2;
            memcpy(next.rows[index].address, request.address, 6);
            memcpy(next.rows[index].key, key, 16);
            next.rows[index].key[0] = 'W';
            if (by_key(next.rows[index].key) >= 0)
                return 2;
        }
        if (request.phone[0])
            memcpy(next.rows[index].phone, request.phone, sizeof request.phone);
    } else {
        index = by_key(key);
        if (index < 0 || (action != ANSWER && action != REMOVE))
            return 2;
    }
    if (action == REMOVE)
        memset(&next.rows[index], 0, sizeof next.rows[index]);
    else {
        next.rows[index].allow = use;
        next.rows[index].skip = skip;
    }
    bool revoke = !prompt && request.token && (action == REMOVE || !use) &&
                  !memcmp(request.address, records.rows[index].address, 6);
    if (revoke)
        request.result = -1;
    if (!commit(&next)) {
        if (action == REMOVE || !use)
            revocation_failed = true;
        return 2;
    }
    *changed = true;
    if (prompt) {
        request.answered = true;
        request.result = use ? 1 : -1;
    }
    return 0;
}

/* A native removal or refusal also withdraws matching wireless permission.
 * The factory handler owns the wired transaction and republishes the list. */
static void revoke_wired(const char id[41], enum action action, uint8_t skip)
{
    pthread_mutex_lock(&lock);
    int index = load_store() ? by_phone(id) : -1;
    bool current =
        request.token && (!strcmp(request.phone, id) ||
                          (index >= 0 && !memcmp(request.address, records.rows[index].address, 6)));
    if (current)
        request.result = -1;
    if (index >= 0) {
        struct catalog next = records;
        if (action == REMOVE)
            memset(&next.rows[index], 0, sizeof next.rows[index]);
        else {
            next.rows[index].allow = 0;
            next.rows[index].skip = skip;
        }
        if (!commit(&next))
            revocation_failed = true;
    }
    pthread_mutex_unlock(&lock);
    if (current)
        notify();
}

/* OnMessage reads the decoded operation under BaseService's mutex. Only
 * private prompt and settings keys are handled instead of the stock method. */
struct user_event {
    const char *service;
    const uint8_t *operation;
};
struct facade {
    const void *vtable;
    uint8_t *base;
};
typedef int (*on_message)(struct facade *, const struct user_event *);
typedef bool (*reply_fn)(void *, int, const int *);
static int message(struct facade *self, const struct user_event *event, enum action action,
                   const char *symbol, const char *reply_symbol)
{
    on_message original = dlsym(RTLD_NEXT, symbol);
    if (!original)
        return (int)0x80000005u;
    if (!self || !self->base || !event || !event->operation || !event->service)
        return original(self, event);
    pthread_mutex_t *mx = (pthread_mutex_t *)(self->base + 0xd0);
    if (pthread_mutex_lock(mx))
        return original(self, event);
    const struct identity *id = (const struct identity *)(event->operation + 0x50);
    char key[16] = {0};
    uint8_t use = 0, skip = 0;
    /* On first load SP_CP_101 can open before its property subscriber
     * has caught up. Only Display can carry the exact all-default object.
     * Both buttons read the live property again at click time. */
    bool cold = action == OPENED && !id->type && !id->model && !id->serial.len &&
                !event->operation[0x78] && !event->operation[0x79];
    char wired[41] = {0};
    bool revoke = (action == REMOVE ||
                   (action == ANSWER && !event->operation[0x78] && event->operation[0x79] <= 1)) &&
                  usb_id(wired, id);
    bool edit = action == ANSWER && event->operation[0x78] == 1 && event->operation[0x79] <= 1 &&
                usb_id(wired, id);
    if ((revoke || edit) && action == ANSWER)
        skip = event->operation[0x79];
    if (id->type == WIRELESS_MARKER && id->model == WIRELESS_MODEL && id->serial.len == 15 &&
        id->serial.p) {
        memcpy(key, id->serial.p, 15);
        if (action != REMOVE) {
            use = event->operation[0x78];
            skip = event->operation[0x79];
        }
    }
    pthread_mutex_unlock(mx);
    if (revoke) {
        revoke_wired(wired, action, skip);
        return original(self, event);
    }
    if (edit) {
        struct record before = {0};
        pthread_mutex_lock(&lock);
        int i = load_store() ? by_phone(wired) : -1;
        if (i >= 0)
            before = records.rows[i];
        pthread_mutex_unlock(&lock);
        int rc = original(self, event);
        sync_usb_choice(&before, skip);
        return rc;
    }
    if (cold) {
        pthread_mutex_lock(&lock);
        if (request.prompt && !request.result && !request.displayed)
            memcpy(key, request.key, sizeof key);
        pthread_mutex_unlock(&lock);
        if (!key[0] || !gr86_handover_can_prompt() || !owns_prompt(key))
            return original(self, event);
        pthread_mutex_lock(&lock);
        if (request.prompt && !request.result && !request.displayed && !request.cold_display &&
            !memcmp(request.key, key, sizeof key)) {
            request.cold_display = true;
            notify();
        }
        pthread_mutex_unlock(&lock);
        return 0;
    }
    if (!valid_key(key, 'W') && !valid_key(key, 'P'))
        return original(self, event);

    reply_fn reply = dlsym(RTLD_NEXT, reply_symbol);
    pthread_mutex_lock(&lock);
    bool ready = symbols();
    pthread_mutex_unlock(&lock);
    if (!ready || !reply)
        return (int)0x80000005u;
    int id_number = api.reply_id(self, event->service);
    if (id_number < 0)
        return (int)0x80000005u;
    bool changed = false, finished = false;
    bool may_prompt = key[0] == 'P' && gr86_handover_can_prompt() && owns_prompt(key);
    pthread_mutex_lock(&lock);
    int rc = apply_event(action, key, use, skip, may_prompt, &changed, &finished);
    if (finished)
        request.prompt = false;
    pthread_mutex_unlock(&lock);
    if (finished && gr86_handover_can_prompt() && owns_prompt(key)) {
        void *data = api.data(), *listener = api.listener();
        if (data)
            api.set_ons(data, false);
        if (listener)
            api.selection(listener, action == ANSWER && !rc ? (use ? 1 : 2) : 0);
    }
    /* Display and Cancel are one-way in carplay_ps. */
    if (action == ANSWER || action == REMOVE)
        (void)reply(self, id_number, &rc);
    if (changed)
        refresh();
    if (finished || changed || rc || action == OPENED)
        notify();
    return 0;
}
#define OBSERVE(fn, id, op)                                                                        \
    EXPORT int fn(struct facade *, const struct user_event *) __asm__(OPNAME(id));                 \
    EXPORT int fn(struct facade *obj, const struct user_event *event)                              \
    {                                                                                              \
        return message(obj, event, op, OPNAME(id), REPLY(id));                                     \
    }
OBSERVE(gr86_set, SET, ANSWER)
OBSERVE(gr86_display, OPEN, OPENED)
OBSERVE(gr86_cancel, CANCEL, DISMISS)
OBSERVE(gr86_delete, DROP, REMOVE)

static bool prompt_id(char out[16])
{
    uint8_t bytes[7];
    int f = open("/dev/urandom", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (f < 0)
        return false;
    ssize_t n = read(f, bytes, sizeof bytes);
    close(f);
    if (n != sizeof bytes)
        return false;
    out[0] = 'P';
    for (int i = 0; i < 7; i++)
        snprintf(out + 1 + i * 2, 3, "%02X", bytes[i]);
    return true;
}
void gr86_consent_cancel(uint64_t token)
{
    pthread_mutex_lock(&lock);
    bool hide = false;
    char key[16] = {0};
    if (token && request.token == token) {
        hide = request.prompt;
        memcpy(key, request.key, 16);
        memset(&request, 0, sizeof request);
    }
    pthread_mutex_unlock(&lock);
    if (hide && owns_prompt(key)) {
        void *data = api.data(), *listener = api.listener();
        if (data)
            api.set_ons(data, false);
        if (listener)
            (void)api.mode(listener, 91, 1, 1);
    }
}
int gr86_consent_displayed(uint64_t token)
{
    pthread_mutex_lock(&lock);
    int shown = token && request.token == token && (request.displayed || request.cold_display);
    pthread_mutex_unlock(&lock);
    return shown;
}
int gr86_consent_result(uint64_t token)
{
    pthread_mutex_lock(&lock);
    int result = token && request.token == token ? request.result : -2;
    pthread_mutex_unlock(&lock);
    return result;
}
int gr86_consent_start(const uint8_t remote[6], uint64_t token, const char *usb)
{
    bool saved = usb && normalized(usb) && remembered_usb(usb);
    if (!token || !remote || !memcmp(remote, (uint8_t[6]){0}, 6) || gr86_consent_fd() < 0 ||
        !gr86_handover_can_prompt())
        return -2;
    pthread_mutex_lock(&lock);
    if (!request.token)
        loaded = false;
    if (!symbols() || request.token || !load_store()) {
        pthread_mutex_unlock(&lock);
        return -2;
    }
    int i = by_address(remote);
    request.token = token;
    memcpy(request.address, remote, 6);
    if (i >= 0 && records.rows[i].skip)
        request.result = records.rows[i].allow ? 1 : -1;
    else if (!(saved && import_usb(usb)) && !prompt_id(request.key))
        request.result = -2;
    struct str serial;
    short_string(&serial, request.key);
    int state = request.result;
    pthread_mutex_unlock(&lock);
    if (state)
        return state;

    void *data = api.data(), *listener = api.listener();
    if (!data || !listener)
        goto fail;
    bool pending = true;
    api.get_ons(data, &pending);
    if (pending || !gr86_handover_can_prompt())
        goto fail;
    if (api.device(listener, WIRELESS_MARKER, WIRELESS_MODEL, &serial) || !owns_prompt(serial.p))
        goto fail;
    pthread_mutex_lock(&lock);
    request.prompt = true;
    pthread_mutex_unlock(&lock);
    if (!gr86_handover_can_prompt() || api.mode(listener, 91, 1, 2))
        goto fail;
    if (!gr86_consent_result(token) && gr86_handover_can_prompt() && owns_prompt(serial.p)) {
        api.selection(listener, 0);
        api.set_ons(data, true);
        if (gr86_consent_result(token))
            api.set_ons(data, false);
    }
    return gr86_consent_result(token);
fail:
    gr86_consent_cancel(token);
    return -2;
}
