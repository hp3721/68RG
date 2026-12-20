#ifndef GR86_TABLET_BACKEND_H
#define GR86_TABLET_BACKEND_H

int gr86_tablet_open(void);
int gr86_tablet_wait(void);
/* Only valid HID samples advance the button state. A held sample may
 * repeat the previous position. LOST means this USB handle is gone. */
enum gr86_tablet_state {
    GR86_TABLET_LOST = -1, GR86_TABLET_RETRY = 0,
    GR86_TABLET_IDLE, GR86_TABLET_DOWN, GR86_TABLET_HELD, GR86_TABLET_UP
};
enum gr86_tablet_state gr86_tablet_read(int *x, int *y);
/* Legacy poll reports one rising edge per physical press. */
int gr86_tablet_poll(int *x, int *y, int *pressed);
void gr86_tablet_close(void);

#endif
