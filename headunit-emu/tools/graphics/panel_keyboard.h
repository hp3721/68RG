#ifndef GR86_PANEL_KEYBOARD_H
#define GR86_PANEL_KEYBOARD_H

struct wl_display;
struct wl_resource;

/* The stock-systemd target links this backend. Keep the older capture-only
 * target and isolated tablet fixture independent of Linux evdev. */
#ifdef GR86_WITH_PANEL_KEYBOARD
int gr86_panel_start(struct wl_display *display);
void gr86_panel_stop(void);
void gr86_panel_bind(struct wl_resource *keyboard);
void gr86_panel_focus(struct wl_resource *primary);
/* In-process F1 edge only. Returns one if queued for the focused client.
 * Requires the opt-in, a keymap, a matching bound keyboard and a surface. */
int gr86_panel_dispatch_f1(int down);
#else
static inline int gr86_panel_start(struct wl_display *d) { (void)d; return 0; }
static inline void gr86_panel_stop(void) {}
static inline void gr86_panel_bind(struct wl_resource *r) { (void)r; }
static inline void gr86_panel_focus(struct wl_resource *r) { (void)r; }
#endif
#endif
