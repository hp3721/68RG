/* QEMU Pixman display adapter for A14's stock CarPlay video surface.
 * The stock receiver and AIR keep their original processes and scene. This
 * client maps only surface 5633 after it has committed a decoded frame.
 * Never include this adapter in a vehicle update. */
#define _GNU_SOURCE
#include <wayland-client.h>
#include "ivi-wm-client.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static struct wl_display *display;
static struct wl_output *output;
static struct ivi_wm *wm;
static struct ivi_wm_screen *screen;
static int width, height, present, mapped;

static void *bind_global(struct wl_registry *registry, uint32_t name,
                         const struct wl_interface *interface, uint32_t version)
{
    return wl_proxy_marshal_constructor_versioned((struct wl_proxy *)registry, 0,
            interface, version, name, interface->name, version, NULL);
}

static void ignored(void *data, void *proxy, ...)
{ (void)data; (void)proxy; }

static void maybe_map(void)
{
    if (!present || mapped || width <= 0 || height <= 0 || !screen) return;
    ivi_wm_create_layout_layer(wm, 4201, 1600, 480);
    ivi_wm_set_layer_destination_rectangle(wm, 4201, 0, 0, 1600, 480);
    ivi_wm_set_surface_type(wm, 5633, 1);
    ivi_wm_layer_add_surface(wm, 4201, 5633);
    ivi_wm_set_surface_source_rectangle(wm, 5633, 0, 0, width, height);
    ivi_wm_set_surface_destination_rectangle(wm, 5633, 0, 0, 800, 480);
    ivi_wm_set_surface_visibility(wm, 5633, 1);
    ivi_wm_set_layer_visibility(wm, 4201, 1);
    ivi_wm_screen_add_layer(screen, 4201);
    ivi_wm_commit_changes(wm);
    mapped = 1;
    fprintf(stderr, "GR86_IVI_VIDEO_OVERLAY mapped=1 surface=5633 width=%d height=%d\n",
            width, height);
}

static void surface_created(void *data, struct ivi_wm *unused, uint32_t id)
{
    (void)data; (void)unused;
    if (id != 5633) return;
    present = 1;
    ivi_wm_surface_sync(wm, id, 0);
    ivi_wm_surface_get(wm, id, 4 | 8);
}

static void surface_destroyed(void *data, struct ivi_wm *unused, uint32_t id)
{
    (void)data; (void)unused;
    if (id != 5633) return;
    present = width = height = 0;
    if (mapped) {
        ivi_wm_set_layer_visibility(wm, 4201, 0);
        ivi_wm_commit_changes(wm);
        mapped = 0;
        fputs("GR86_IVI_VIDEO_OVERLAY mapped=0 surface=5633\n", stderr);
    }
}

static void surface_size(void *data, struct ivi_wm *unused, uint32_t id,
                         int32_t w, int32_t h)
{
    (void)data; (void)unused;
    if (id != 5633 || w <= 0 || h <= 0) return;
    width = w; height = h;
    if (mapped) {
        ivi_wm_set_surface_source_rectangle(wm, 5633, 0, 0, w, h);
        ivi_wm_commit_changes(wm);
    }
}

static void surface_stats(void *data, struct ivi_wm *unused, uint32_t id,
                          uint32_t frames, uint32_t pid)
{
    (void)data; (void)unused; (void)pid;
    if (id == 5633 && frames > 0) maybe_map();
}

static void global(void *data, struct wl_registry *registry, uint32_t name,
                   const char *interface, uint32_t version)
{
    (void)data;
    if (!output && !strcmp(interface, "wl_output"))
        output = bind_global(registry, name, &wl_output_interface, version < 2 ? version : 2);
    if (!wm && !strcmp(interface, "ivi_wm"))
        wm = bind_global(registry, name, &ivi_wm_interface, version < 2 ? version : 2);
}

static void global_remove(void *data, struct wl_registry *registry, uint32_t name)
{ (void)data; (void)registry; (void)name; }

static const struct wl_registry_listener registry_listener = {global, global_remove};
#define IGNORE(field) .field=(__typeof__(((struct ivi_wm_listener *)0)->field))ignored
static const struct ivi_wm_listener wm_listener = {
    IGNORE(surface_visibility), IGNORE(layer_visibility),
    IGNORE(surface_opacity), IGNORE(layer_opacity),
    IGNORE(surface_source_rectangle), IGNORE(layer_source_rectangle),
    IGNORE(surface_destination_rectangle), IGNORE(layer_destination_rectangle),
    .surface_created=surface_created, IGNORE(layer_created),
    .surface_destroyed=surface_destroyed, IGNORE(layer_destroyed),
    IGNORE(surface_error), IGNORE(layer_error),
    .surface_size=surface_size, .surface_stats=surface_stats,
    IGNORE(layer_surface_added)
};

int main(void)
{
    display = wl_display_connect(NULL);
    if (!display) return 1;
    struct wl_registry *registry = (struct wl_registry *)wl_proxy_marshal_constructor(
            (struct wl_proxy *)display, 1, &wl_registry_interface, NULL);
    wl_registry_add_listener(registry, &registry_listener, NULL);
    if (wl_display_roundtrip(display) < 0 || !wm || !output) return 2;
    ivi_wm_add_listener(wm, &wm_listener, NULL);
    screen = ivi_wm_create_screen(wm, output);
    if (!screen) return 3;
    if (wl_display_roundtrip(display) < 0) return 4;
    fputs("GR86_IVI_VIDEO_OVERLAY ready=1\n", stderr);
    while (wl_display_dispatch(display) >= 0) { }
    wl_display_disconnect(display);
    return 0;
}
