/* Read-only IVI telemetry for the isolated A14 Weston server.
 * No arguments: observe until disconnected or stopped.
 * --check-idle: exit 0 for absent 5633, 1 for occupied, 2 for unknown.
 * Absence is a synchronized observation, never a reservation.
 *
 * A14 8377 ivi-controller binds v1 and replays existing surface IDs at
 * 0x4800..0x4824. surface_sync(0) adds this client's listener (0x4bdb).
 * surface_get bits 2 and 4 request visibility and geometry (0x6069).
 * Actual size is event 14, not the destination rectangle. Each successful
 * get also sends event 15 (0x6115). Its frame count comes from the surface
 * callback at 0x3920. draw=1 means the counter advanced since our previous
 * sample of this lifetime. Neither stats nor visibility prove scanout.
 */
#define _GNU_SOURCE
#include <wayland-client.h>
#include "ivi-wm-client.h"
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { AIR, VIDEO, COUNT, SAMPLE_MS = 500, HEARTBEAT_MS = 15000 };
struct surface {
    uint32_t id, created, destroyed, errors;
    int present, subscribed, dirty, uncertain;
    int width, height, visible;
    uint32_t frames;
    int stats, draw, awaiting_stats, awaiting_visibility;
};

struct observer {
    struct ivi_wm *wm;
    uint32_t global;
    int failed;
    struct surface surfaces[COUNT];
};

static struct surface *find_surface(void *data, uint32_t id)
{
    struct observer *o = data;
    if (id == 4097) return &o->surfaces[AIR];
    if (id == 5633) return &o->surfaces[VIDEO];
    return NULL;
}

static void lifetime(struct surface *s, int present)
{
    if (!s) return;
    if (present) {
        /* Keep errors on the failed lifetime and its destruction report.
         * A replacement surface can reuse the ID without inheriting them. */
        if (!s->present) s->errors = 0;
        ++s->created;
    } else ++s->destroyed;
    s->present = present;
    s->dirty = 1;
    s->subscribed = s->uncertain = 0;
    s->width = s->height = 0;
    s->visible = -1;
    s->frames = 0;
    s->stats = s->draw = s->awaiting_stats = s->awaiting_visibility = 0;
}

static void created(void *data, struct ivi_wm *wm, uint32_t id)
{
    (void)wm;
    lifetime(find_surface(data, id), 1);
}

static void destroyed(void *data, struct ivi_wm *wm, uint32_t id)
{
    (void)wm;
    lifetime(find_surface(data, id), 0);
}

static void visibility(void *data, struct ivi_wm *wm, uint32_t id, int32_t visible)
{
    (void)wm;
    struct surface *s = find_surface(data, id);
    if (!s || !s->present) return;
    s->awaiting_visibility = 0;
    if (visible != 0 && visible != 1) visible = -1;
    if (s->visible != visible) s->dirty = 1;
    s->visible = visible;
}

static void size(void *data, struct ivi_wm *wm, uint32_t id, int32_t w, int32_t h)
{
    (void)wm;
    struct surface *s = find_surface(data, id);
    if (!s || !s->present) return;
    if (w < 1 || h < 1 || w > 16384 || h > 16384) w = h = 0;
    if (s->width != w || s->height != h) s->dirty = 1;
    s->width = w;
    s->height = h;
}

static void stats(void *data, struct ivi_wm *wm, uint32_t id, uint32_t frames, uint32_t pid)
{
    (void)wm; (void)pid;
    struct surface *s = find_surface(data, id);
    if (!s || !s->present) return;
    int draw = s->stats && frames > s->frames;
    if (!s->stats || frames != s->frames || draw != s->draw) s->dirty = 1;
    s->draw = draw;
    s->frames = frames;
    s->stats = 1;
    s->awaiting_stats = 0;
}

static void surface_error(void *data, struct ivi_wm *wm, uint32_t id,
                          uint32_t code, const char *text)
{
    (void)wm; (void)code; (void)text;
    struct surface *s = find_surface(data, id);
    if (!s) return;
    ++s->errors;
    s->dirty = s->uncertain = 1;
}

/* Use exact listener signatures. Discard every other argument at entry. */
static void ignore_id(void *d, struct ivi_wm *wm, uint32_t id)
{ (void)d; (void)wm; (void)id; }
static void ignore_value(void *d, struct ivi_wm *wm, uint32_t id, int32_t v)
{ (void)d; (void)wm; (void)id; (void)v; }
static void ignore_rect(void *d, struct ivi_wm *wm, uint32_t id,
                        int32_t x, int32_t y, int32_t w, int32_t h)
{ (void)d; (void)wm; (void)id; (void)x; (void)y; (void)w; (void)h; }
static void ignore_layer_error(void *d, struct ivi_wm *wm, uint32_t id,
                               uint32_t code, const char *message)
{ (void)d; (void)wm; (void)id; (void)code; (void)message; }
static void ignore_member(void *d, struct ivi_wm *wm, uint32_t layer, uint32_t surface)
{ (void)d; (void)wm; (void)layer; (void)surface; }
static void ignore_log(const char *format, va_list args)
{ (void)format; (void)args; }

static const struct ivi_wm_listener listener = {
    .surface_visibility = visibility, .layer_visibility = ignore_value,
    .surface_opacity = ignore_value, .layer_opacity = ignore_value,
    .surface_source_rectangle = ignore_rect, .layer_source_rectangle = ignore_rect,
    .surface_destination_rectangle = ignore_rect, .layer_destination_rectangle = ignore_rect,
    .surface_created = created, .layer_created = ignore_id,
    .surface_destroyed = destroyed, .layer_destroyed = ignore_id,
    .surface_error = surface_error, .layer_error = ignore_layer_error,
    .surface_size = size, .surface_stats = stats, .layer_surface_added = ignore_member
};

static void global(void *data, struct wl_registry *registry, uint32_t name,
                   const char *interface, uint32_t version)
{
    struct observer *o = data;
    if (strcmp(interface, "ivi_wm")) return;
    if (o->wm || !version) { o->failed = 1; return; }
    o->global = name;
    o->wm = (struct ivi_wm *)wl_proxy_marshal_constructor_versioned((struct wl_proxy *)registry,
            WL_REGISTRY_BIND, &ivi_wm_interface, 1, name, "ivi_wm", 1u, NULL);
    if (!o->wm || ivi_wm_add_listener(o->wm, &listener, o) < 0) o->failed = 1;
}

static void removed(void *data, struct wl_registry *registry, uint32_t name)
{
    (void)registry;
    struct observer *o = data;
    if (o->wm && name == o->global) o->failed = 1;
}

static const struct wl_registry_listener registry_listener = { global, removed };

static void timeout(int sig)
{
    (void)sig;
    static const char failure[] = "GR86_IVI_IDLE=0\nGR86_IVI_READY=0\nGR86_IVI_ERROR code=5\n";
    ssize_t ignored = write(STDOUT_FILENO, failure, sizeof failure - 1);
    (void)ignored;
    _exit(2);
}

static int barrier(struct wl_display *display, struct observer *o)
{
    alarm(5);
    int rc = wl_display_roundtrip(display);
    alarm(0);
    return rc >= 0 && !o->failed && o->wm;
}

static void query(struct observer *o)
{
    for (int i = 0; i < COUNT; ++i) {
        struct surface *s = &o->surfaces[i];
        if (!s->present) continue;
        if (!s->subscribed) {
            ivi_wm_surface_sync(o->wm, s->id, 0);
            s->subscribed = 1;
        }
        s->awaiting_stats = s->awaiting_visibility = 1;
        ivi_wm_surface_get(o->wm, s->id, 2 | 4);
    }
}

static uint64_t milliseconds(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return 0;
    return (uint64_t)now.tv_sec * 1000u + now.tv_nsec / 1000000u;
}

static void publish(struct observer *o, uint64_t ms, int heartbeat)
{
    for (int i = 0; i < COUNT; ++i) {
        struct surface *s = &o->surfaces[i];
        /* Stats alone cannot renew a prior visibility observation. Leave
         * the last property intact when the entire query went unanswered. */
        if (s->awaiting_visibility && !s->awaiting_stats && s->visible != -1) {
            s->visible = -1;
            s->dirty = 1;
        }
        if (s->awaiting_stats && s->stats) {
            s->stats = s->draw = 0;
            s->frames = 0;
            s->dirty = 1;
        }
        if (!heartbeat && !s->dirty) continue;
        printf("GR86_IVI_SURFACE ms=%llu id=%u present=%d created=%u destroyed=%u "
               "width=%d height=%d visible=%d stats=%d frames=%u draw=%d errors=%u\n",
               (unsigned long long)ms, s->id, s->present, s->created, s->destroyed,
               s->width, s->height, s->visible, s->stats, s->frames, s->draw, s->errors);
        s->dirty = 0;
    }
}

/* Dispatch lifecycle events promptly. Coalesce property reads and output
 * to at most two samples per second even during rapid surface churn. */
static int wait_sample(struct wl_display *display, struct observer *o, uint64_t deadline)
{
    struct pollfd fd = { .fd = wl_display_get_fd(display), .events = POLLIN };
    for (;;) {
        if (wl_display_dispatch_pending(display) < 0 || o->failed) return 0;
        uint64_t now = milliseconds();
        if (!now) return 0;
        if (now >= deadline) return 1;
        int rc = poll(&fd, 1, (int)(deadline - now));
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0 || (fd.revents & (POLLERR | POLLHUP | POLLNVAL))) return 0;
        if ((fd.revents & POLLIN) && wl_display_dispatch(display) < 0) return 0;
    }
}

static int observe(struct wl_display *display, int check)
{
    struct observer o = { .surfaces = {
        [AIR] = { .id = 4097, .visible = -1 },
        [VIDEO] = { .id = 5633, .visible = -1 }
    }};
    struct wl_registry *registry = (struct wl_registry *)wl_proxy_marshal_constructor(
        (struct wl_proxy *)display, WL_DISPLAY_GET_REGISTRY, &wl_registry_interface, NULL);
    int result = 2;
    if (!registry || wl_registry_add_listener(registry, &registry_listener, &o) < 0)
        goto done;
    /* The bind is issued inside the first roundtrip. A second roundtrip
     * orders the controller's existing-surface replay before any idle test. */
    if (!barrier(display, &o) || !barrier(display, &o)) goto done;
    int prior_idle = -1;
    uint64_t heartbeat = 0;
    for (;;) {
        query(&o);
        if (!barrier(display, &o)) goto done;
        uint64_t now = milliseconds();
        if (!now) goto done;
        int uncertain = o.surfaces[VIDEO].uncertain || o.surfaces[AIR].uncertain;
        if (check && uncertain) goto done;
        int idle = !o.surfaces[VIDEO].present && !uncertain;
        if (prior_idle < 0) puts("GR86_IVI_READY=1");
        if (prior_idle != idle || now >= heartbeat) printf("GR86_IVI_IDLE=%d\n", idle);
        publish(&o, now, now >= heartbeat);
        if (now >= heartbeat) heartbeat = now + HEARTBEAT_MS;
        if (fflush(stdout)) goto done;
        if (check) {
            result = idle ? 0 : 1;
            break;
        }
        prior_idle = idle;
        if (!wait_sample(display, &o, now + SAMPLE_MS)) goto done;
    }
done:
    if (o.wm) wl_proxy_destroy((struct wl_proxy *)o.wm);
    if (registry) wl_proxy_destroy((struct wl_proxy *)registry);
    return result;
}

int main(int argc, char **argv)
{
    int check = argc == 2 && !strcmp(argv[1], "--check-idle");
    if (argc != 1 && !check) return 2;
    wl_log_set_handler_client(ignore_log);
    if (unsetenv("WAYLAND_SOCKET") || unsetenv("WAYLAND_DEBUG") ||
        setenv("XDG_RUNTIME_DIR", "/tmp", 1) ||
        signal(SIGALRM, timeout) == SIG_ERR) return 2;
    alarm(5);
    struct wl_display *display = wl_display_connect("wayland-0");
    alarm(0);
    int rc = display ? observe(display, check) : 2;
    if (display) wl_display_disconnect(display);
    if (rc == 2) {
        puts("GR86_IVI_IDLE=0");
        puts("GR86_IVI_READY=0");
        printf("GR86_IVI_ERROR code=%d\n", display ? 2 : 1);
    }
    return rc;
}
