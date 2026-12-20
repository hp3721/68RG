/* QEMU PC/GTK PS/2 pointer reader for the isolated compositor.
 * The pinned A14 guest has no PS/2 input driver, so the emulator-only
 * compositor reads its virtual i8042 ports directly. */
#define _GNU_SOURCE
#include "ps2_backend.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/io.h>
#include <time.h>
#include <unistd.h>

static int active;
static uint8_t packet[3];
static unsigned position;
static int cursor_x=800,cursor_y=240,last_left;

static unsigned long long now_ms(void)
{
    struct timespec now={0};
    clock_gettime(CLOCK_MONOTONIC,&now);
    return (unsigned long long)now.tv_sec*1000+
           (unsigned long long)now.tv_nsec/1000000;
}

static int wait_input_ready(void)
{
    unsigned long long deadline=now_ms()+100;
    while (now_ms()<deadline) {
        if (!(inb(0x64)&2)) return 1;
        usleep(100);
    }
    return 0;
}

static int mouse_command(uint8_t command)
{
    if (!wait_input_ready()) return -1;
    outb(0xd4,0x64);
    if (!wait_input_ready()) return -1;
    outb(command,0x60);
    unsigned long long deadline=now_ms()+100;
    while (now_ms()<deadline) {
        uint8_t status=inb(0x64);
        if (status&1) {
            uint8_t reply=inb(0x60);
            if ((status&0x20) && reply==0xfa) return 0;
        } else usleep(100);
    }
    return -1;
}

int gr86_ps2_open(void)
{
    if (ioperm(0x60,5,1)) {
        perror("GR86 QEMU PS2 ioperm"); return -1;
    }
    for (unsigned i=0;i<32 && (inb(0x64)&1);i++) (void)inb(0x60);
    if (!wait_input_ready()) return -1;
    outb(0xa8,0x64); /* enable virtual PS/2 auxiliary port */
    if (mouse_command(0xf6) || mouse_command(0xf4)) {
        fputs("GR86 QEMU PS2 mouse enable failed\n",stderr); return -1;
    }
    active=1;
    fputs("GR86 QEMU PS2 mouse ready=1\n",stderr);
    return 0;
}

int gr86_ps2_poll(int *x,int *y,int *pressed)
{
    if (!active) return 0;
    int moved=0;
    *pressed=0;
    for (unsigned i=0;i<32 && (inb(0x64)&1);i++) {
        uint8_t status=inb(0x64);
        uint8_t data=inb(0x60);
        if (!(status&0x20)) continue;
        if (!position && !(data&8)) continue;
        packet[position++]=data;
        if (position<3) continue;
        position=0;
        if (packet[0]&0xc0) continue;
        int dx=(int8_t)packet[1],dy=(int8_t)packet[2];
        cursor_x+=dx; cursor_y-=dy;
        if (cursor_x<0) cursor_x=0;
        if (cursor_x>1599) cursor_x=1599;
        if (cursor_y<0) cursor_y=0;
        if (cursor_y>479) cursor_y=479;
        int left=packet[0]&1;
        *pressed |= left && !last_left;
        last_left=left;
        moved=1;
    }
    if (moved) {
        *x=cursor_x; *y=cursor_y;
        fprintf(stderr,"GR86 QEMU PS2 x=%d y=%d click=%d\n",*x,*y,*pressed);
    }
    return moved;
}
