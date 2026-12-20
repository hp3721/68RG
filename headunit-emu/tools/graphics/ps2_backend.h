#ifndef GR86_PS2_BACKEND_H
#define GR86_PS2_BACKEND_H
int gr86_ps2_open(void);
int gr86_ps2_poll(int *x,int *y,int *pressed);
#endif
