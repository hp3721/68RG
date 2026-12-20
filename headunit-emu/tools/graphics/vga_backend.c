/* Isolated QEMU standard-VGA backend for the A14 Wayland compositor.
 * BAR0 holds XRGB pixels; BAR2+0x500 has Bochs display registers. This is
 * guest-only emulator code and never runs on the head unit. */
#define _GNU_SOURCE
#include "vga_backend.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <time.h>
#include <unistd.h>

enum { WIDTH=1600,HEIGHT=480,BAR2_BYTES=4096,MAX_PAGES=3,
       BGA_VIRTUAL_WIDTH=6,BGA_VIRTUAL_HEIGHT=7,BGA_X_OFFSET=8,BGA_Y_OFFSET=9 };
static volatile uint32_t *framebuffer;
static uint32_t *vram;
static volatile uint16_t *registers;
static int display_width=WIDTH;
static size_t mapped_bytes, page_pixels;
static unsigned draws,front_page,pages;
static int console_metrics,write_combined;
static uint64_t max_copy_us;
static uint32_t cursor_background[17*17];
static int cursor_x=800,cursor_y=240,cursor_active,cursor_saved;

static void cursor_restore(void)
{
    if (!cursor_saved) return;
    for (int dy=-8;dy<=8;dy++) for (int dx=-8;dx<=8;dx++) {
        int x=cursor_x+dx,y=cursor_y+dy;
        if (x>=0 && x<display_width && y>=0 && y<HEIGHT)
            framebuffer[(size_t)y*display_width+x]=cursor_background[(dy+8)*17+dx+8];
    }
    cursor_saved=0;
}

static void cursor_draw(void)
{
    if (!cursor_active || !framebuffer) return;
    for (int dy=-8;dy<=8;dy++) for (int dx=-8;dx<=8;dx++) {
        int x=cursor_x+dx,y=cursor_y+dy;
        if (x<0 || x>=display_width || y<0 || y>=HEIGHT) continue;
        volatile uint32_t *pixel=framebuffer+(size_t)y*display_width+x;
        cursor_background[(dy+8)*17+dx+8]=*pixel;
        if ((dx==0 && dy>=-7 && dy<=7) ||
            (dy==0 && dx>=-7 && dx<=7))
            *pixel=(dx==0 || dy==0)?0x00ffffffu:0;
    }
    cursor_saved=1;
}

void gr86_vga_pointer(int x,int y)
{
    if (!framebuffer) return;
    cursor_restore();
    cursor_x=x<0?0:(x>=display_width?display_width-1:x);
    cursor_y=y<0?0:(y>=HEIGHT?HEIGHT-1:y);
    cursor_active=1;
    cursor_draw();
}

static int read_hex(const char *path,unsigned *value)
{
    FILE *file=fopen(path,"r");
    int okay=file && fscanf(file,"%x",value)==1;
    if (file) fclose(file);
    return okay;
}

static int find_standard_vga(char *name,size_t length)
{
    DIR *directory=opendir("/sys/bus/pci/devices");
    if (!directory) return -1;
    struct dirent *entry;
    int found=-1;
    while ((entry=readdir(directory))) {
        char path[512];
        unsigned vendor=0,device=0;
        snprintf(path,sizeof path,"/sys/bus/pci/devices/%s/vendor",entry->d_name);
        if (!read_hex(path,&vendor)) continue;
        snprintf(path,sizeof path,"/sys/bus/pci/devices/%s/device",entry->d_name);
        if (!read_hex(path,&device)) continue;
        if (vendor==0x1234 && device==0x1111 && strlen(entry->d_name)+1<=length) {
            strcpy(name,entry->d_name);
            found=0;
            break;
        }
    }
    closedir(directory);
    return found;
}

/* resource0_wc is the kernel's write-combining alias for a prefetchable
 * PCI BAR. Keep control MMIO on resource2. Refuse to map beyond BAR0. */
static uint32_t *map_pixels(const char *name, size_t bytes)
{
    char path[256];
    for (int wc=1;wc>=0;wc--) {
        snprintf(path,sizeof path,"/sys/bus/pci/devices/%s/resource0%s",
                 name,wc?"_wc":"");
        int fd=open(path,O_RDWR|O_SYNC);
        if (fd<0) continue;
        /* A14's libc predates the exported fstat symbol. The binary sysfs
         * resource reports the BAR size as its end offset. mmap below
         * uses an explicit offset of zero regardless of the file position. */
        off_t length=lseek(fd,0,SEEK_END);
        unsigned slots=1;
        if (length>0) {
            if ((uint64_t)length<bytes) { close(fd); continue; }
            while (slots<MAX_PAGES && (uint64_t)length>=bytes*(slots+1))
                slots++;
        }
        while (slots) {
            void *ptr=mmap(NULL,bytes*slots,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
            if (ptr!=MAP_FAILED) {
                mapped_bytes=bytes*slots;
                write_combined=wc;
                close(fd);
                return ptr;
            }
            --slots;
        }
        close(fd);
    }
    return MAP_FAILED;
}

static void finish_pixel_writes(void)
{
    /* Drain write-combined stores before publishing a new visible page. */
    __asm__ __volatile__("sfence" ::: "memory");
}

int gr86_vga_open(void)
{
    if (framebuffer || registers) return -1;
    display_width=getenv("GR86_QEMU_CROP_LEFT")?WIDTH/2:WIDTH;
    if (mount("sysfs","/sys","sysfs",0,NULL) && errno!=EBUSY) {
        perror("GR86 QEMU VGA sysfs"); return -1;
    }
    char name[32]={0},path[256];
    if (find_standard_vga(name,sizeof name)) {
        fputs("GR86 QEMU VGA PCI 1234:1111 absent\n",stderr); return -1;
    }
    page_pixels=(size_t)display_width*HEIGHT;
    const char *tablet=getenv("GR86_QEMU_TABLET_INPUT");
    console_metrics=tablet && !strcmp(tablet,"wait");
    snprintf(path,sizeof path,"/sys/bus/pci/devices/%s/resource2",name);
    int control=open(path,O_RDWR|O_SYNC);
    if (control<0) {
        perror("GR86 QEMU VGA resource");
        return -1;
    }
    void *mapped_pixels=map_pixels(name,page_pixels*4);
    void *mapped_control=mmap(NULL,BAR2_BYTES,PROT_READ|PROT_WRITE,
                              MAP_SHARED,control,0);
    close(control);
    if (mapped_pixels==MAP_FAILED || mapped_control==MAP_FAILED) {
        perror("GR86 QEMU VGA mmap");
        if (mapped_pixels!=MAP_FAILED) munmap(mapped_pixels,mapped_bytes);
        if (mapped_control!=MAP_FAILED) munmap(mapped_control,BAR2_BYTES);
        return -1;
    }
    volatile uint16_t *bga=(volatile uint16_t *)mapped_control+0x500/2;
    if (bga[0]<0xb0c0 || bga[0]>0xb0c5) {
        fputs("GR86 QEMU VGA BGA ID invalid\n",stderr);
        munmap(mapped_pixels,mapped_bytes);
        munmap(mapped_control,BAR2_BYTES);
        return -1;
    }
    bga[4]=0;
    bga[1]=display_width;
    bga[2]=HEIGHT;
    bga[3]=32;
    bga[4]=0x41;
    bga[BGA_X_OFFSET]=0;
    bga[BGA_Y_OFFSET]=0;
    if (bga[1]!=display_width || bga[2]!=HEIGHT || bga[3]!=32 || !(bga[4]&1) ||
        bga[BGA_VIRTUAL_WIDTH]!=display_width || bga[BGA_VIRTUAL_HEIGHT]<HEIGHT ||
        bga[BGA_X_OFFSET]!=0 || bga[BGA_Y_OFFSET]!=0) {
        fputs("GR86 QEMU VGA mode rejected\n",stderr);
        munmap(mapped_pixels,mapped_bytes);
        munmap(mapped_control,BAR2_BYTES);
        return -1;
    }
    vram=mapped_pixels;
    framebuffer=vram;
    registers=mapped_control;
    front_page=0;
    pages=1;
    while (pages<MAX_PAGES && (pages+1)*page_pixels*4<=mapped_bytes &&
           (pages+1)*HEIGHT<=bga[BGA_VIRTUAL_HEIGHT]) pages++;
    if (console_metrics)
        dprintf(STDOUT_FILENO,"GR86_VGA_MODE width=%d height=%u pages=%u wc=%d\n",
                display_width,HEIGHT,pages,write_combined);
    fprintf(stderr,"GR86 QEMU VGA ready=1 mode=%dx480x32\n",display_width);
    return 0;
}

int gr86_vga_ready(void) { return framebuffer!=NULL; }

void gr86_vga_draw(const void *bgra,size_t stride,int width,int height)
{
    if (!framebuffer || !bgra || width!=WIDTH || height!=HEIGHT ||
        stride<(size_t)WIDTH*4) return;
    struct timespec start={0},stop={0};
    clock_gettime(CLOCK_MONOTONIC,&start);
    const unsigned char *base=bgra;
    unsigned next=(front_page+1)%pages;
    uint32_t *target=vram+page_pixels*next;
    for (int y=0;y<HEIGHT;y++)
        memcpy(target+(size_t)y*display_width,base+(size_t)y*stride,(size_t)display_width*4);
    framebuffer=target;
    cursor_saved=0;
    cursor_draw();
    finish_pixel_writes();
    if (pages>1) {
        volatile uint16_t *bga=registers+0x500/2;
        bga[BGA_Y_OFFSET]=(uint16_t)(next*HEIGHT);
        if (bga[BGA_Y_OFFSET]!=next*HEIGHT) {
            /* Keep the display usable if a different VGA model clamps the
             * offset. The source Wayland buffer is still held here. */
            bga[BGA_Y_OFFSET]=0;
            if (bga[BGA_Y_OFFSET]!=0) {
                fputs("GR86 QEMU VGA scanout offset unknown\n",stderr);
                gr86_vga_close();
                return;
            }
            pages=1;
            next=0;
            framebuffer=vram;
            for (int y=0;y<HEIGHT;y++)
                memcpy(vram+(size_t)y*display_width,base+(size_t)y*stride,(size_t)display_width*4);
            cursor_saved=0;
            cursor_draw();
            finish_pixel_writes();
            if (console_metrics) dprintf(STDOUT_FILENO,"GR86_VGA_FALLBACK pages=1\n");
        }
    }
    front_page=next;
    if (!clock_gettime(CLOCK_MONOTONIC,&stop)) {
        uint64_t first=(uint64_t)start.tv_sec*1000000u+start.tv_nsec/1000u;
        uint64_t last=(uint64_t)stop.tv_sec*1000000u+stop.tv_nsec/1000u;
        if (last-first>max_copy_us) max_copy_us=last-first;
        if (console_metrics && (draws<5 || (draws+1)%120==0))
            dprintf(STDOUT_FILENO,"GR86_VGA_FRAME ms=%llu count=%u copy_us=%llu max_us=%llu page=%u\n",
                    (unsigned long long)(last/1000),draws+1,(unsigned long long)(last-first),
                    (unsigned long long)max_copy_us,next);
        if (draws<3)
            fprintf(stderr,"GR86 QEMU VGA draw=%u us=%llu\n",draws+1,
                    (unsigned long long)(last-first));
    }
    draws++;
}

void gr86_vga_close(void)
{
    if (vram) munmap(vram,mapped_bytes);
    if (registers) munmap((void *)registers,BAR2_BYTES);
    framebuffer=NULL;
    vram=NULL;
    registers=NULL;
    mapped_bytes=page_pixels=0;
    draws=front_page=pages=0;
    max_copy_us=0;
    cursor_saved=cursor_active=0;
}
