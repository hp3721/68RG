#ifndef GR86_VGA_BACKEND_H
#define GR86_VGA_BACKEND_H
#include <stddef.h>
int gr86_vga_open(void);
int gr86_vga_ready(void);
void gr86_vga_draw(const void *bgra,size_t stride,int width,int height);
void gr86_vga_pointer(int x,int y);
void gr86_vga_close(void);
#endif
