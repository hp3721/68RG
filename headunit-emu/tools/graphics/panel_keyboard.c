/* Optional A14 panel keyboard on the parent compositor's Wayland loop.
 * Only a virtual input device with the exact stock name can feed F1. */
#define _GNU_SOURCE
#include "panel_keyboard.h"
#include <wayland-server.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/memfd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define VIRTUAL_INPUT "/sys/devices/virtual/input"
#define PANEL_NAME "key_service_input"
_Static_assert(KEY_F1 == 59, "A14 evdev ABI");
/* wl_keyboard.key carries the evdev code. XKB uses that code plus eight.
 * No includes, user layouts, modifier actions or other key definitions. */
static const char keymap[] =
    "xkb_keymap {\n"
    " xkb_keycodes \"panel\" { minimum=8; maximum=255; <FK01>=67; };\n"
    " xkb_types \"panel\" { type \"ONE_LEVEL\" { modifiers=None; "
    "map[None]=Level1; level_name[Level1]=\"Any\"; }; };\n"
    " xkb_compatibility \"panel\" { };\n"
    " xkb_symbols \"panel\" { key <FK01> { type=\"ONE_LEVEL\", [ F1 ] }; };\n"
    "};\n";

static struct wl_display *display;
static struct wl_event_source *discovery,*input;
static struct wl_list keyboards;
static struct wl_resource *target,*focused;
static int map_fd=-1,device_fd=-1,pressed,discard,previous_error=-1;

static int create_keymap(void)
{
    /* A14's libc predates the memfd_create wrapper. Include the final NUL
     * for xkb_keymap_new_from_string and seal before sharing the fd. */
    int fd=(int)syscall(SYS_memfd_create,"gr86-panel",MFD_CLOEXEC|MFD_ALLOW_SEALING);
    if (fd<0) return -1;
    ssize_t n=write(fd,keymap,sizeof keymap);
    if (n!=(ssize_t)sizeof keymap || lseek(fd,0,SEEK_SET)<0 ||
        fcntl(fd,F_ADD_SEALS,F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE|F_SEAL_SEAL)<0) {
        int error=n>=0 && n!=(ssize_t)sizeof keymap ? EIO : errno;
        close(fd);
        errno=error;
        return -1;
    }
    /* Weston 1.13 on the guest kernel maps the keymap read-only using
     * MAP_SHARED. A writable file description causes that kernel to reject
     * the sealed mapping. dup() would still refer to the writable handle. */
    char path[48];
    int npath=snprintf(path,sizeof path,"/proc/self/fd/%d",fd);
    if (npath<=0 || (size_t)npath>=sizeof path) {
        close(fd);
        errno=EINVAL;
        return -1;
    }
    int ro=open(path,O_RDONLY|O_CLOEXEC);
    int saved=errno;
    close(fd);
    if (ro<0) { errno=saved; return -1; }
    int flags=fcntl(ro,F_GETFL);
    if (flags<0 || (flags&O_ACCMODE)!=O_RDONLY) {
        saved=flags<0?errno:EACCES;
        close(ro);
        errno=saved;
        return -1;
    }
    return ro;
}

static void leave(void)
{
    if (!focused) return;
    wl_keyboard_send_leave(focused,wl_display_next_serial(display),target);
    focused=NULL;
    pressed=0;
    dprintf(STDOUT_FILENO,"GR86_PANEL_FOCUS=0\n");
}

void gr86_panel_focus(struct wl_resource *primary)
{
    if (!display) return;
    if (primary!=target) {
        leave();
        target=primary;
        dprintf(STDOUT_FILENO,"GR86_PANEL_TARGET set=%d keyboards=%d\n",
                target!=NULL,wl_list_length(&keyboards));
    }
    if (!target || focused) return;
    struct wl_resource *r;
    wl_resource_for_each(r,&keyboards) {
        if (wl_resource_get_client(r)!=wl_resource_get_client(target)) continue;
        focused=r;
        struct wl_array keys;
        wl_array_init(&keys);
        uint32_t serial=wl_display_next_serial(display);
        wl_keyboard_send_enter(r,serial,target,&keys);
        wl_keyboard_send_modifiers(r,serial,0,0,0,0);
        dprintf(STDOUT_FILENO,"GR86_PANEL_FOCUS=1\n");
        break;
    }
}

static void keyboard_destroyed(struct wl_resource *r)
{
    wl_list_remove(wl_resource_get_link(r));
    dprintf(STDOUT_FILENO,"GR86_PANEL_UNBIND=1\n");
    if (focused==r) {
        focused=NULL;
        pressed=0;
        dprintf(STDOUT_FILENO,"GR86_PANEL_FOCUS=0\n");
    }
}

static void keyboard_release(struct wl_client *client,struct wl_resource *r)
{ (void)client; wl_resource_destroy(r); }

static const struct wl_keyboard_interface keyboard_impl={.release=keyboard_release};

void gr86_panel_bind(struct wl_resource *r)
{
    wl_resource_set_implementation(r,&keyboard_impl,NULL,keyboard_destroyed);
    wl_list_insert(&keyboards,wl_resource_get_link(r));
    wl_keyboard_send_keymap(r,WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1,map_fd,sizeof keymap);
    dprintf(STDOUT_FILENO,"GR86_PANEL_BIND=1\n");
    gr86_panel_focus(target);
}

int gr86_panel_dispatch_f1(int down)
{
    if (!display || !focused || (down!=0 && down!=1) || pressed==down) return 0;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC,&now)) return 0;
    uint32_t ms=(uint32_t)((uint64_t)now.tv_sec*1000u+(uint64_t)now.tv_nsec/1000000u);
    wl_keyboard_send_key(focused,wl_display_next_serial(display),ms,KEY_F1,
                         down ? WL_KEYBOARD_KEY_STATE_PRESSED : WL_KEYBOARD_KEY_STATE_RELEASED);
    pressed=down;
    wl_display_flush_clients(display);
    dprintf(STDOUT_FILENO,"GR86_PANEL_KEY ms=%u code=59 down=%d\n",ms,down);
    return 1;
}

static int numbered(const char *name,const char *prefix)
{
    size_t n=strlen(prefix);
    if (strncmp(name,prefix,n)) return 0;
    const char *suffix=name+n;
    size_t digits=strspn(suffix,"0123456789");
    return digits>0 && digits<=10 && suffix[digits]=='\0';
}

/* Read only the virtual sysfs inventory. Never open an evdev node just to
 * discover what it is. Verify the name again on the fd before the first read. */
static int panel_device(void)
{
    DIR *root=opendir(VIRTUAL_INPUT);
    if (!root) return -1;
    int result=-1,error=ENOENT;
    struct dirent *dev;
    while (result<0 && (dev=readdir(root))) {
        if (!numbered(dev->d_name,"input")) continue;
        char path[128],name[64];
        int n=snprintf(path,sizeof path,VIRTUAL_INPUT "/%s/name",dev->d_name);
        if (n<0 || (size_t)n>=sizeof path) continue;
        int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
        if (fd<0) continue;
        ssize_t bytes=read(fd,name,sizeof name);
        close(fd);
        if (bytes!=(ssize_t)sizeof PANEL_NAME || memcmp(name,PANEL_NAME "\n",sizeof PANEL_NAME))
            continue;
        path[n-5]='\0'; /* strip /name */
        DIR *parent=opendir(path);
        if (!parent) { error=errno; continue; }
        struct dirent *node;
        while ((node=readdir(parent))) {
            if (!numbered(node->d_name,"event")) continue;
            int len=snprintf(path,sizeof path,"/dev/input/%s",node->d_name);
            if (len<0 || (size_t)len>=sizeof path) continue;
            fd=open(path,O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
            if (fd<0) { error=errno; continue; }
            int size=ioctl(fd,EVIOCGNAME(sizeof name),name);
            if (size==(int)sizeof PANEL_NAME && !memcmp(name,PANEL_NAME,sizeof PANEL_NAME)) {
                result=fd;
                break;
            }
            error=size<0 ? errno : ENODEV;
            close(fd);
        }
        closedir(parent);
    }
    closedir(root);
    if (result<0) errno=error;
    return result;
}

static void status(int error)
{
    if (previous_error!=error) {
        dprintf(STDOUT_FILENO,"GR86_PANEL_OPEN=%d errno=%d\n",!error,error);
        previous_error=error;
    }
}

static void reset_pressed(void)
{
    /* On loss, revoke the old key state through focus. Do not invent an up
     * or fetch an unrelated device's full key bitmap. */
    if (pressed) {
        leave();
        gr86_panel_focus(target);
        wl_display_flush_clients(display);
    }
}

static void handle_event(const struct input_event *event)
{
    if (event->type==EV_SYN && event->code==SYN_DROPPED) {
        discard=1;
        reset_pressed();
    } else if (discard) {
        if (event->type==EV_SYN && event->code==SYN_REPORT) discard=0;
    } else if (event->type==EV_KEY && event->code==KEY_F1) {
        dprintf(STDOUT_FILENO,"GR86_PANEL_DEVICE down=%d focus=%d\n",
                event->value==1,focused!=NULL);
        gr86_panel_dispatch_f1(event->value);
    }
}

static int on_input(int fd,uint32_t mask,void *data)
{
    (void)data;
    int error=ENODEV;
    if (mask&WL_EVENT_READABLE) {
        struct input_event events[16];
        ssize_t bytes=read(fd,events,sizeof events);
        if (bytes>0 && (size_t)bytes%sizeof events[0]==0) {
            for (size_t i=0;i<(size_t)bytes/sizeof events[0];i++) handle_event(&events[i]);
            if (!(mask&(WL_EVENT_HANGUP|WL_EVENT_ERROR))) return 0;
        } else if (bytes<0) {
            error=errno;
            if ((error==EINTR || error==EAGAIN) && !(mask&(WL_EVENT_HANGUP|WL_EVENT_ERROR)))
                return 0;
        }
    }
    reset_pressed();
    wl_event_source_remove(input);
    input=NULL;
    close(device_fd);
    device_fd=-1;
    status(error);
    wl_event_source_timer_update(discovery,1000);
    return 0;
}

static int discover(void *data)
{
    (void)data;
    device_fd=panel_device();
    if (device_fd>=0) {
        input=wl_event_loop_add_fd(wl_display_get_event_loop(display),device_fd,
                                   WL_EVENT_READABLE,on_input,NULL);
        if (input) {
            discard=0;
            status(0);
            return 0; /* The timer stays disarmed while connected. */
        }
        int error=errno;
        close(device_fd);
        device_fd=-1;
        errno=error;
    }
    status(errno);
    wl_event_source_timer_update(discovery,1000);
    return 0;
}

int gr86_panel_start(struct wl_display *server)
{
    const char *enabled=getenv("GR86_PANEL_KEYS");
    if (!enabled || strcmp(enabled,"1")) return 0;
    map_fd=create_keymap();
    if (map_fd>=0) discovery=wl_event_loop_add_timer(wl_display_get_event_loop(server),discover,NULL);
    if (!discovery) {
        dprintf(STDOUT_FILENO,"GR86_PANEL_BIND=0 errno=%d\n",errno);
        if (map_fd>=0) close(map_fd);
        map_fd=-1;
        return 0;
    }
    display=server;
    wl_list_init(&keyboards);
    discover(NULL);
    return 1;
}

void gr86_panel_stop(void)
{
    if (input) wl_event_source_remove(input);
    if (discovery) wl_event_source_remove(discovery);
    if (device_fd>=0) close(device_fd);
    if (map_fd>=0) close(map_fd);
    input=discovery=NULL;
    display=NULL;
    target=focused=NULL;
    device_fd=map_fd=previous_error=-1;
    pressed=discard=0;
}
