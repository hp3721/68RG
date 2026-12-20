/* Capture one shared-memory frame from an A14 Wayland client in a private VM. */
#define _GNU_SOURCE
#include <wayland-server.h>
#include "fullscreen-shell.h"
#include "vga_backend.h"
#include "ps2_backend.h"
#include "tablet_backend.h"
#include "panel_keyboard.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>

struct surface {
    struct wl_resource *buffer;
    struct wl_resource *callback;
    unsigned output;
    int input_unmap_pending;
};

/* A14 has two local connectors and a separate Weston transmitter. Keep the
 * auxiliary connector out of the driver's VGA image and touch focus. */
static unsigned local_outputs=1;
static const unsigned output_ids[2]={0,1};

static struct wl_display *server_display;
static struct wl_event_source *agree_timer,*carplay_timer,*ps2_timer,*tablet_timer;
static int tablet_active,tablet_console,panel_active;
static int scanout_only;
static int scanout_since_press;
static struct wl_resource *pointer_resource,*touch_resource,*presented_surface;
static int agree_armed,agree_done,carplay_armed;
static int live_listener=-1,live_client=-1;
static struct wl_event_source *live_client_source;
static unsigned char *live_frame;
static size_t live_length,live_offset;
static char live_command[64];
static size_t live_command_length;

static void live_close(void)
{
    if (live_client_source) { wl_event_source_remove(live_client_source); live_client_source=NULL; }
    if (live_client>=0) { close(live_client); live_client=-1; }
    free(live_frame); live_frame=NULL;
    live_length=live_offset=live_command_length=0;
}

static void live_touch(unsigned int x,unsigned int y)
{
    if (!touch_resource || !presented_surface || x>=1600 || y>=480) return;
    struct timespec now={0};
    clock_gettime(CLOCK_MONOTONIC,&now);
    uint32_t ms=(uint32_t)((uint64_t)now.tv_sec*1000u+(uint64_t)now.tv_nsec/1000000u);
    if (tablet_console) {
        scanout_since_press=1;
        dprintf(STDOUT_FILENO,"GR86_TABLET_DISPATCH ms=%u\n",ms);
    }
    wl_touch_send_down(touch_resource,wl_display_next_serial(server_display),ms,
                       presented_surface,0,wl_fixed_from_int((int)x),wl_fixed_from_int((int)y));
    wl_touch_send_frame(touch_resource);
    wl_touch_send_up(touch_resource,wl_display_next_serial(server_display),ms+40,0);
    wl_touch_send_frame(touch_resource);
    wl_display_flush_clients(server_display);
    fprintf(stderr,"GR86 live touch x=%u y=%u\n",x,y);
}

static int ps2_tick(void *unused)
{
    (void)unused;
    int x=0,y=0,pressed=0;
    if (gr86_ps2_poll(&x,&y,&pressed)) {
        gr86_vga_pointer(x,y);
        if (pressed) live_touch((unsigned)x,(unsigned)y);
    }
    if (ps2_timer) wl_event_source_timer_update(ps2_timer,16);
    return 0;
}

/* A USB contact belongs to the client and primary surface that received
 * its down. A replacement must wait for the next physical press. */
static struct tablet_contact {
    struct wl_resource *touch,*surface;
    int x,y,moved;
} contact;

static void tablet_cancel(void)
{
    if (!contact.touch) return;
    wl_touch_send_cancel(contact.touch);
    contact=(struct tablet_contact){0};
}

static void input_surface(struct wl_resource *surface)
{
    if (contact.surface && contact.surface!=surface) tablet_cancel();
    presented_surface=surface;
    if (panel_active) gr86_panel_focus(surface);
}

static void tablet_dispatch(enum gr86_tablet_state state,int x,int y)
{
    if (state==GR86_TABLET_DOWN) {
        int bound=touch_resource && presented_surface &&
            wl_resource_get_client(touch_resource)==wl_resource_get_client(presented_surface);
        if (tablet_console)
            dprintf(STDOUT_FILENO,"GR86_TABLET_PRESS touch=%d surface=%d\n",
                    touch_resource!=NULL,bound);
        if (!bound) return;
        contact=(struct tablet_contact){touch_resource,presented_surface,x,y,0};
    } else if (!contact.touch || (state!=GR86_TABLET_HELD && state!=GR86_TABLET_UP)) {
        return;
    }
    int moved=x!=contact.x || y!=contact.y;
    if (state==GR86_TABLET_HELD && !moved) return;

    struct timespec now={0};
    clock_gettime(CLOCK_MONOTONIC,&now);
    uint32_t ms=(uint32_t)((uint64_t)now.tv_sec*1000u+(uint64_t)now.tv_nsec/1000000u);
    if (state==GR86_TABLET_DOWN) {
        if (tablet_console) {
            scanout_since_press=1;
            dprintf(STDOUT_FILENO,"GR86_TABLET_DISPATCH ms=%u\n",ms);
        }
        wl_touch_send_down(contact.touch,wl_display_next_serial(server_display),ms,
                           contact.surface,0,wl_fixed_from_int(x),wl_fixed_from_int(y));
    } else if (moved) {
        /* A release report can carry the last position. Deliver it in
         * the same frame as up, which has no coordinate fields. */
        wl_touch_send_motion(contact.touch,ms,0,wl_fixed_from_int(x),wl_fixed_from_int(y));
        contact.x=x;
        contact.y=y;
        contact.moved=1;
    }
    if (state==GR86_TABLET_UP)
        wl_touch_send_up(contact.touch,wl_display_next_serial(server_display),ms,0);
    wl_touch_send_frame(contact.touch);
    if (state==GR86_TABLET_UP) {
        if (tablet_console)
            dprintf(STDOUT_FILENO,"GR86_TABLET_RELEASE ms=%u moved=%d\n",ms,contact.moved);
        contact=(struct tablet_contact){0};
    }
    wl_display_flush_clients(server_display);
}

static int tablet_tick(void *unused)
{
    (void)unused;
    int x=0,y=0;
    static int first_report=1;
    enum gr86_tablet_state state=gr86_tablet_read(&x,&y);
    if (state==GR86_TABLET_LOST) {
        tablet_cancel();
        wl_display_flush_clients(server_display);
        gr86_tablet_close();
        tablet_active=0;
        return 0;
    }
    if (state!=GR86_TABLET_RETRY) {
        if (tablet_console && first_report)
            dprintf(STDOUT_FILENO,"GR86_TABLET_REPORT=1\n");
        first_report=0;
        tablet_dispatch(state,x,y);
    }
    if (tablet_timer) wl_event_source_timer_update(tablet_timer,16);
    return 0;
}

static int live_client_event(int fd,uint32_t mask,void *data)
{
    (void)data;
    if (mask & (WL_EVENT_HANGUP|WL_EVENT_ERROR)) { live_close(); return 0; }
    if (mask & WL_EVENT_READABLE) {
        char input[128];
        ssize_t count=recv(fd,input,sizeof input,0);
        if (count==0) { live_close(); return 0; }
        if (count<0 && errno!=EAGAIN && errno!=EWOULDBLOCK) { live_close(); return 0; }
        if (count>0) for (ssize_t i=0;i<count;i++) {
            char c=input[i];
            if (c=='\n') {
                live_command[live_command_length]=0;
                unsigned int x=0,y=0;
                char extra=0;
                if (sscanf(live_command,"T %u %u %c",&x,&y,&extra)==2) live_touch(x,y);
                live_command_length=0;
            } else if (c>=32 && c<=126 && live_command_length<sizeof live_command-1) {
                live_command[live_command_length++]=c;
            } else live_command_length=0;
        }
    }
    if ((mask & WL_EVENT_WRITABLE) && live_frame) {
        while (live_offset<live_length) {
            ssize_t n=send(fd,live_frame+live_offset,live_length-live_offset,MSG_NOSIGNAL);
            if (n>0) { live_offset+=(size_t)n; continue; }
            if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) break;
            live_close(); return 0;
        }
        if (live_offset==live_length) {
            free(live_frame); live_frame=NULL; live_length=live_offset=0;
            wl_event_source_fd_update(live_client_source,WL_EVENT_READABLE);
        }
    }
    return 0;
}

static int live_accept(int fd,uint32_t mask,void *data)
{
    (void)data;
    if (!(mask & WL_EVENT_READABLE)) return 0;
    int peer=accept(fd,NULL,NULL);
    if (peer<0) return 0;
    if (live_client>=0) { close(peer); return 0; }
    int flags=fcntl(peer,F_GETFL);
    if (flags<0 || fcntl(peer,F_SETFL,flags|O_NONBLOCK)<0) { close(peer); return 0; }
    live_client=peer;
    live_client_source=wl_event_loop_add_fd(wl_display_get_event_loop(server_display),peer,
                                             WL_EVENT_READABLE,live_client_event,NULL);
    if (!live_client_source) live_close();
    else fputs("GR86 live viewer connected\n",stderr);
    return 0;
}

static int live_start(void)
{
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    if (fd<0) return -1;
    int yes=1;
    struct sockaddr_in address={.sin_family=AF_INET,.sin_port=htons(9090),
                                .sin_addr={.s_addr=htonl(INADDR_ANY)}};
    if (setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&yes,sizeof yes) ||
        bind(fd,(struct sockaddr *)&address,sizeof address) || listen(fd,1) ||
        !wl_event_loop_add_fd(wl_display_get_event_loop(server_display),fd,
                              WL_EVENT_READABLE,live_accept,NULL)) {
        close(fd); return -1;
    }
    live_listener=fd;
    fputs("GR86 live viewer listener ready\n",stderr);
    return 0;
}

static int agree_click(void *data)
{
    (void)data;
    int touch_mode=getenv("GR86_INJECT_TOUCH")!=NULL;
    if (!(touch_mode?touch_resource:pointer_resource) || !presented_surface) {
        fputs("GR86 guest input resource unavailable; no action sent\n",stderr);
        return 0;
    }
    uint32_t serial=wl_display_next_serial(server_display);
    uint32_t now_ms;
    struct timespec now={0};
    clock_gettime(CLOCK_MONOTONIC,&now);
    now_ms=(uint32_t)((uint64_t)now.tv_sec*1000u+(uint64_t)now.tv_nsec/1000000u);
    if (touch_mode) {
        wl_touch_send_down(touch_resource,serial,now_ms,presented_surface,0,
                           wl_fixed_from_int(400),wl_fixed_from_int(420));
        wl_touch_send_frame(touch_resource);
        wl_touch_send_up(touch_resource,wl_display_next_serial(server_display),now_ms+50,0);
        wl_touch_send_frame(touch_resource);
    } else {
        wl_pointer_send_enter(pointer_resource,serial,presented_surface,
                              wl_fixed_from_int(400),wl_fixed_from_int(420));
        wl_pointer_send_motion(pointer_resource,now_ms,
                               wl_fixed_from_int(400),wl_fixed_from_int(420));
        wl_pointer_send_button(pointer_resource,wl_display_next_serial(server_display),
                               now_ms,0x110,WL_POINTER_BUTTON_STATE_PRESSED);
        wl_pointer_send_button(pointer_resource,wl_display_next_serial(server_display),
                               now_ms+50,0x110,WL_POINTER_BUTTON_STATE_RELEASED);
    }
    wl_display_flush_clients(server_display);
    agree_done=1;
    fprintf(stderr,"GR86 guest-only I Agree %s sent at 400,420\n",touch_mode?"touch":"pointer click");
    return 0;
}

static int carplay_click(void *data)
{
    (void)data;
    if (touch_resource && presented_surface) {
        live_touch(130,320);
        fputs("GR86 guest-only CarPlay tile touch sent at 130,320\n",stderr);
    } else fputs("GR86 guest-only CarPlay tile touch unavailable\n",stderr);
    return 0;
}

static size_t capture(struct wl_resource *buffer)
{
    static long last_second=-1;
    static uint64_t last_stream_ms;
    static int home_marker,video_saved;
    static int have_live_video_sample,live_video_reported;
    static uint64_t previous_live_video_sample;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC,&now)) return 0;
    uint64_t now_ms=(uint64_t)now.tv_sec*1000u+(uint64_t)now.tv_nsec/1000000u;
    /* Always present the latest committed QEMU surface. Only the optional
     * PPM socket is rate limited. Skipping a final VGA commit can leave a
     * static page stuck at an intermediate animation frame indefinitely. */
    int save_frame=!scanout_only && last_second!=now.tv_sec;
    int stream_frame=live_client_source && live_client>=0 && !live_frame &&
        (!last_stream_ms || now_ms-last_stream_ms>=100);
    if (!gr86_vga_ready() && !save_frame && !stream_frame) return 0;
    if (save_frame) last_second=now.tv_sec;
    if (stream_frame) last_stream_ms=now_ms;
    struct wl_shm_buffer *shm=wl_shm_buffer_get(buffer);
    if (!shm) { fputs("GR86 graphics non-SHM buffer\n",stderr); return 0; }
    int width=wl_shm_buffer_get_width(shm),height=wl_shm_buffer_get_height(shm);
    int stride=wl_shm_buffer_get_stride(shm);
    uint32_t format=wl_shm_buffer_get_format(shm);
    if (width<1 || width>1600 || height<1 || height>480 ||
        stride<width*4 || (format!=WL_SHM_FORMAT_XRGB8888 && format!=WL_SHM_FORMAT_ARGB8888)) {
        fputs("GR86 graphics invalid SHM dimensions or format\n",stderr);
        return 0;
    }
    FILE *out=save_frame?fopen("/run/output/frame.ppm","wb"):NULL;
    if (save_frame && !out) { perror("GR86 graphics output"); return 0; }
    char header[64];
    int header_size=snprintf(header,sizeof header,"P6\n%d %d\n255\n",width,height);
    if (header_size<1 || (size_t)header_size>=sizeof header) {
        if (out) fclose(out);
        return 0;
    }
    if (out && fwrite(header,1,(size_t)header_size,out)!=(size_t)header_size) {
        fclose(out); return 0;
    }
    unsigned char *pending=NULL;
    size_t frame_size=(size_t)header_size+(size_t)width*(size_t)height*3;
    if (stream_frame && frame_size<=1600u*480u*3u+64u) {
        pending=malloc(frame_size+4);
        if (pending) {
            uint32_t n=(uint32_t)frame_size;
            pending[0]=(unsigned char)(n>>24); pending[1]=(unsigned char)(n>>16);
            pending[2]=(unsigned char)(n>>8); pending[3]=(unsigned char)n;
            memcpy(pending+4,header,(size_t)header_size);
        }
    }
    unsigned char *row=(out || pending)?malloc((size_t)width*3):NULL;
    if ((out || pending) && !row) { if (out) fclose(out); free(pending); return 0; }
    size_t nonzero=0;
    int complete=1;
    wl_shm_buffer_begin_access(shm);
    const unsigned char *pixels=wl_shm_buffer_get_data(shm);
    if (gr86_vga_ready())
        gr86_vga_draw(pixels,(size_t)stride,width,height);
    int live_video=getenv("GR86_COMBINED_LIVE") && width==1600 && height==480 &&
        !access("/run/gr86-wayland/carplay-overlay-mapped",F_OK);
    uint64_t live_video_sample=14695981039346656037ULL;
    if (live_video && !live_video_reported) {
        for (int y=0;y<height;y+=8) {
            for (int x=0;x<width;x+=8) {
                const unsigned char *pixel=pixels+(size_t)y*stride+(size_t)x*4;
                uint32_t rgb=(uint32_t)pixel[2]<<16 | (uint32_t)pixel[1]<<8 | pixel[0];
                live_video_sample=(live_video_sample^rgb)*1099511628211ULL;
            }
        }
    }
    /* The narrow Home profile's CarPlay tile has a green patch at 100,300.
     * Arm the one-shot offline tap only after that patch is actually drawn;
     * a fixed post-caution delay fired before Home became interactive. */
    if ((carplay_timer || getenv("GR86_SYNTHETIC_VIDEO")) && width>100 && height>300) {
        const unsigned char *tile=pixels+(size_t)300*stride+(size_t)100*4;
        if (tile[1]>140 && tile[1]>tile[2]+70 && tile[1]>tile[0]+70) {
            if (carplay_timer && !carplay_armed) {
                carplay_armed=1;
                wl_event_source_timer_update(carplay_timer,1500);
                fputs("GR86 guest-only CarPlay tile visible; touch armed\n",stderr);
            }
            if (getenv("GR86_SYNTHETIC_VIDEO") && !home_marker) {
                int marker=open("/run/gr86-wayland/home-tile-visible",O_CREAT|O_EXCL|O_WRONLY,0444);
                if (marker>=0) { close(marker); home_marker=1; }
                fputs("GR86 guest-only Home tile visible; video probe armed\n",stderr);
            }
        }
    }
    int video_candidate=0;
    if (getenv("GR86_SYNTHETIC_VIDEO") && !video_saved &&
        width>400 && height>200 &&
        !access("/run/gr86-wayland/carplay-overlay-mapped",F_OK)) {
        const unsigned char *sample=pixels+(size_t)200*stride+(size_t)400*4;
        video_candidate=(unsigned)sample[0]+sample[1]+sample[2]>100;
    }
    if (scanout_only && !row && width==1600 && height==480) {
        /* Inspect only the visible half in cached client memory. The
         * measurements are timing and sample counts, never pixel values.
         * An unchanged scanout is not evidence of a rejected touch. */
        static uint32_t previous[480/8][800/8];
        static uint64_t last_change_ms;
        static unsigned commits,changed_commits,reports;
        unsigned changed=0;
        for (int y=0;y<480;y+=8) for (int x=0;x<800;x+=8) {
            const unsigned char *b=pixels+(size_t)y*stride+(size_t)x*4;
            uint32_t color=b[0]|((uint32_t)b[1]<<8)|((uint32_t)b[2]<<16);
            nonzero+=color!=0;
            changed+=previous[y/8][x/8]!=color;
            previous[y/8][x/8]=color;
        }
        commits++;
        if (changed) changed_commits++;
        if (tablet_console && reports<120 &&
            (scanout_since_press || (changed && now_ms-last_change_ms>=250))) {
            dprintf(STDOUT_FILENO,
                    "GR86_SCANOUT ms=%llu frames=%u changes=%u samples=%u after_press=%d\n",
                    (unsigned long long)now_ms,commits,changed_commits,changed,
                    scanout_since_press);
            reports++;
        }
        if (changed) last_change_ms=now_ms;
        scanout_since_press=0;
    } else if (!row) {
        /* Direct VGA already has the XRGB pixels. Sample sparsely for the
         * presented-surface gate instead of converting a second full frame. */
        for (int y=0;y<height;y+=8) for (int x=0;x<width;x+=8) {
            const unsigned char *b=pixels+(size_t)y*stride+(size_t)x*4;
            nonzero+=(b[0]!=0)+(b[1]!=0)+(b[2]!=0);
        }
    } else for (int y=0;y<height;y++) {
        for (int x=0;x<width;x++) {
            const unsigned char *b=pixels+(size_t)y*stride+(size_t)x*4;
            row[x*3]=b[2]; row[x*3+1]=b[1]; row[x*3+2]=b[0];
            nonzero+=(b[0]!=0)+(b[1]!=0)+(b[2]!=0);
        }
        if (out && fwrite(row,3,(size_t)width,out)!=(size_t)width) {
            complete=0; break;
        }
        if (pending) memcpy(pending+4+(size_t)header_size+(size_t)y*(size_t)width*3,
                            row,(size_t)width*3);
    }
    wl_shm_buffer_end_access(shm);
    free(row);
    if ((out && fclose(out)) || !complete) {
        free(pending);
        perror("GR86 graphics close"); return 0;
    }
    if (video_candidate) {
        FILE *source=fopen("/run/output/frame.ppm","rb");
        FILE *target=fopen("/run/output/video-frame.ppm","wb");
        int copied=source && target;
        char block[8192];
        size_t n;
        while (copied && (n=fread(block,1,sizeof block,source))>0)
            copied=fwrite(block,1,n,target)==n;
        if (source && ferror(source)) copied=0;
        if (source) fclose(source);
        if (target && fclose(target)) copied=0;
        if (copied) {
            video_saved=1;
            fputs("GR86 guest-only synthetic video outer frame saved\n",stderr);
        }
    }
    if (pending && live_client_source) {
        live_frame=pending; live_length=frame_size+4; live_offset=0;
        wl_event_source_fd_update(live_client_source,WL_EVENT_READABLE|WL_EVENT_WRITABLE);
    } else free(pending);
    if (!live_video) {
        have_live_video_sample=0;
    } else if (!live_video_reported && nonzero) {
        if (have_live_video_sample && live_video_sample!=previous_live_video_sample) {
            static const char marker[]="\nGR86 live CarPlay changing outer frames=1\n";
            if (write(STDERR_FILENO,marker,sizeof marker-1)==(ssize_t)(sizeof marker-1))
                live_video_reported=1;
        }
        previous_live_video_sample=live_video_sample;
        have_live_video_sample=1;
    }
    if (!scanout_only)
        fprintf(stderr,"GR86 graphics captured width=%d height=%d format=%u\n",width,height,format);
    return nonzero;
}

static void surface_destroy(struct wl_client *client,struct wl_resource *resource)
{ (void)client; wl_resource_destroy(resource); }
static void surface_attach(struct wl_client *client,struct wl_resource *resource,
                           struct wl_resource *buffer,int32_t x,int32_t y)
{
    (void)client;(void)x;(void)y;
    struct surface *s=wl_resource_get_user_data(resource);
    s->buffer=buffer;
    s->input_unmap_pending=(tablet_active || panel_active) && !buffer;
    if (!scanout_only) fprintf(stderr,"GR86 outer attach buffer=%d\n",buffer!=NULL);
}
static void surface_damage(struct wl_client *client,struct wl_resource *resource,
                           int32_t x,int32_t y,int32_t width,int32_t height)
{ (void)client;(void)resource;(void)x;(void)y;(void)width;(void)height; }
static void surface_frame(struct wl_client *client,struct wl_resource *resource,uint32_t id)
{
    struct surface *s=wl_resource_get_user_data(resource);
    if (!scanout_only) fprintf(stderr,"GR86 outer frame request existing=%d\n",s->callback!=NULL);
    s->callback=wl_resource_create(client,&wl_callback_interface,1,id);
}
static void surface_region(struct wl_client *client,struct wl_resource *resource,
                           struct wl_resource *region)
{ (void)client;(void)resource;(void)region; }
static void surface_commit(struct wl_client *client,struct wl_resource *resource)
{
    (void)client;
    struct surface *s=wl_resource_get_user_data(resource);
    if (!scanout_only)
        fprintf(stderr,"GR86 outer commit buffer=%d callback=%d\n",
                s->buffer!=NULL,s->callback!=NULL);
    if (s->input_unmap_pending) {
        s->input_unmap_pending=0;
        if (presented_surface==resource) input_surface(NULL);
    }
    if (s->buffer) {
        size_t nonzero=s->output==0 ? capture(s->buffer) : 0;
        if (nonzero) input_surface(resource);
        if (nonzero && agree_timer && !agree_armed && !agree_done) {
            presented_surface=resource;
            agree_armed=1;
            wl_event_source_timer_update(agree_timer,1000);
            fprintf(stderr,"GR86 guest-only input armed after %zu nonzero channels\n",nonzero);
        }
        wl_buffer_send_release(s->buffer);
        s->buffer=NULL;
    }
    if (s->callback) {
        struct timespec now={0};
        clock_gettime(CLOCK_MONOTONIC,&now);
        uint32_t milliseconds=(uint32_t)((uint64_t)now.tv_sec*1000u+
                                         (uint64_t)now.tv_nsec/1000000u);
        wl_callback_send_done(s->callback,milliseconds);
        wl_resource_destroy(s->callback);
        s->callback=NULL;
    }
}
static const struct wl_surface_interface surface_implementation={
    .destroy=surface_destroy,.attach=surface_attach,.damage=surface_damage,
    .frame=surface_frame,.set_opaque_region=surface_region,
    .set_input_region=surface_region,.commit=surface_commit
};
static void surface_free(struct wl_resource *resource)
{
    if (presented_surface==resource) input_surface(NULL);
    free(wl_resource_get_user_data(resource));
}
static void region_destroy(struct wl_client *client,struct wl_resource *resource)
{ (void)client; wl_resource_destroy(resource); }
static void region_change(struct wl_client *client,struct wl_resource *resource,
                          int32_t x,int32_t y,int32_t width,int32_t height)
{ (void)client;(void)resource;(void)x;(void)y;(void)width;(void)height; }
static const struct wl_region_interface region_implementation={
    .destroy=region_destroy,.add=region_change,.subtract=region_change
};
static void create_surface(struct wl_client *client,struct wl_resource *resource,uint32_t id)
{
    (void)resource;
    struct surface *s=calloc(1,sizeof *s);
    if (s && local_outputs>1) s->output=UINT32_MAX;
    struct wl_resource *r=wl_resource_create(client,&wl_surface_interface,1,id);
    if (!s || !r) { free(s); wl_client_post_no_memory(client); return; }
    wl_resource_set_implementation(r,&surface_implementation,s,surface_free);
}
static void create_region(struct wl_client *client,struct wl_resource *resource,uint32_t id)
{
    (void)resource;
    struct wl_resource *r=wl_resource_create(client,&wl_region_interface,1,id);
    if (!r) { wl_client_post_no_memory(client); return; }
    wl_resource_set_implementation(r,&region_implementation,NULL,NULL);
}
static const struct wl_compositor_interface compositor_implementation={
    .create_surface=create_surface,.create_region=create_region
};
static void bind_compositor(struct wl_client *client,void *data,uint32_t version,uint32_t id)
{
    (void)data;(void)version;
    struct wl_resource *r=wl_resource_create(client,&wl_compositor_interface,1,id);
    if (!r) { wl_client_post_no_memory(client); return; }
    wl_resource_set_implementation(r,&compositor_implementation,NULL,NULL);
}

static void shell_release(struct wl_client *client,struct wl_resource *resource)
{ (void)client; wl_resource_destroy(resource); }
static void assign_output(struct wl_resource *surface,struct wl_resource *output)
{
    const unsigned *id=output ? wl_resource_get_user_data(output) : NULL;
    if (!surface) {
        if ((tablet_active || panel_active) && (!id || !*id)) input_surface(NULL);
        return;
    }
    struct surface *s=wl_resource_get_user_data(surface);
    if (s) {
        s->output=id ? *id : 0;
        if ((tablet_active || panel_active) && s->output!=0 && presented_surface==surface)
            input_surface(NULL);
        fprintf(stderr,"GR86 outer surface on output=%u\n",s->output);
    }
}
static void shell_present(struct wl_client *client,struct wl_resource *resource,
                          struct wl_resource *surface,uint32_t method,struct wl_resource *output)
{ (void)client;(void)resource;(void)method;assign_output(surface,output); }
static void shell_present_mode(struct wl_client *client,struct wl_resource *resource,
                               struct wl_resource *surface,struct wl_resource *output,
                               int32_t framerate,uint32_t feedback)
{
    (void)resource;(void)framerate;
    assign_output(surface,output);
    struct wl_resource *r=wl_resource_create(client,&zwp_fullscreen_shell_mode_feedback_v1_interface,1,feedback);
    if (!r) { wl_client_post_no_memory(client); return; }
    zwp_fullscreen_shell_mode_feedback_v1_send_mode_successful(r);
}
static const struct zwp_fullscreen_shell_v1_interface shell_implementation={
    .release=shell_release,.present_surface=shell_present,
    .present_surface_for_mode=shell_present_mode
};
static void bind_shell(struct wl_client *client,void *data,uint32_t version,uint32_t id)
{
    (void)data;(void)version;
    struct wl_resource *r=wl_resource_create(client,&zwp_fullscreen_shell_v1_interface,1,id);
    if (!r) { wl_client_post_no_memory(client); return; }
    wl_resource_set_implementation(r,&shell_implementation,NULL,NULL);
    zwp_fullscreen_shell_v1_send_capability(r,ZWP_FULLSCREEN_SHELL_V1_CAPABILITY_ARBITRARY_MODES);
}

static void bind_output(struct wl_client *client,void *data,uint32_t version,uint32_t id)
{
    const unsigned index=*(const unsigned *)data;
    struct wl_resource *r=wl_resource_create(client,&wl_output_interface,version<2?version:2,id);
    if (!r) { wl_client_post_no_memory(client); return; }
    wl_resource_set_implementation(r,NULL,data,NULL);
    wl_output_send_geometry(r,(int32_t)index*1600,0,1600,480,WL_OUTPUT_SUBPIXEL_UNKNOWN,
                            "GR86",index ? "Auxiliary QEMU" : "Isolated QEMU",WL_OUTPUT_TRANSFORM_NORMAL);
    wl_output_send_mode(r,WL_OUTPUT_MODE_CURRENT|WL_OUTPUT_MODE_PREFERRED,1600,480,60000);
    if (wl_resource_get_version(r)>=2) {
        wl_output_send_scale(r,1);
        wl_output_send_done(r);
    }
}

static void pointer_set_cursor(struct wl_client *client,struct wl_resource *resource,
                               uint32_t serial,struct wl_resource *surface,
                               int32_t hotspot_x,int32_t hotspot_y)
{ (void)client;(void)resource;(void)serial;(void)surface;(void)hotspot_x;(void)hotspot_y; }
static void pointer_release(struct wl_client *client,struct wl_resource *resource)
{ (void)client; wl_resource_destroy(resource); }
static const struct wl_pointer_interface pointer_implementation={
    .set_cursor=pointer_set_cursor,.release=pointer_release
};
static void pointer_free(struct wl_resource *resource)
{ if (pointer_resource==resource) pointer_resource=NULL; }
static void seat_get_pointer(struct wl_client *client,struct wl_resource *resource,uint32_t id)
{
    struct wl_resource *r=wl_resource_create(client,&wl_pointer_interface,
                                             wl_resource_get_version(resource),id);
    if (!r) { wl_client_post_no_memory(client); return; }
    wl_resource_set_implementation(r,&pointer_implementation,NULL,pointer_free);
    pointer_resource=r;
    fputs("GR86 guest parent pointer bound\n",stderr);
}
static void seat_get_keyboard(struct wl_client *client,struct wl_resource *resource,uint32_t id)
{
    struct wl_resource *r=wl_resource_create(client,&wl_keyboard_interface,
                                             wl_resource_get_version(resource),id);
    if (!r) wl_client_post_no_memory(client);
    else if (panel_active) gr86_panel_bind(r);
}
static void touch_release(struct wl_client *client,struct wl_resource *resource)
{ (void)client; wl_resource_destroy(resource); }
static const struct wl_touch_interface touch_implementation={.release=touch_release};
static void touch_free(struct wl_resource *resource)
{
    /* Its protocol object is already being destroyed. Never send to it. */
    if (contact.touch==resource) contact=(struct tablet_contact){0};
    if (touch_resource==resource) touch_resource=NULL;
}
static void seat_get_touch(struct wl_client *client,struct wl_resource *resource,uint32_t id)
{
    struct wl_resource *r=wl_resource_create(client,&wl_touch_interface,
                                             wl_resource_get_version(resource),id);
    if (!r) { wl_client_post_no_memory(client); return; }
    wl_resource_set_implementation(r,&touch_implementation,NULL,touch_free);
    tablet_cancel();
    touch_resource=r;
    if (tablet_console) dprintf(STDOUT_FILENO,"GR86_TABLET_BOUND=1\n");
    fputs("GR86 guest parent touch bound\n",stderr);
}
static void seat_release(struct wl_client *client,struct wl_resource *resource)
{ (void)client; wl_resource_destroy(resource); }
static const struct wl_seat_interface seat_implementation={
    .get_pointer=seat_get_pointer,.get_keyboard=seat_get_keyboard,
    .get_touch=seat_get_touch,.release=seat_release
};
static void bind_seat(struct wl_client *client,void *data,uint32_t version,uint32_t id)
{
    (void)data;
    struct wl_resource *r=wl_resource_create(client,&wl_seat_interface,
                                             version<3?version:3,id);
    if (!r) { wl_client_post_no_memory(client); return; }
    wl_resource_set_implementation(r,&seat_implementation,NULL,NULL);
    wl_seat_send_capabilities(r,WL_SEAT_CAPABILITY_POINTER |
                              (panel_active ? WL_SEAT_CAPABILITY_KEYBOARD : 0) |
                              ((getenv("GR86_INJECT_TOUCH") || getenv("GR86_LIVE_UI") ||
                                tablet_active)?
                               WL_SEAT_CAPABILITY_TOUCH:0));
    if (wl_resource_get_version(r)>=2) wl_seat_send_name(r,"gr86-guest-pointer");
}

int main(void)
{
    const char *dual=getenv("GR86_QEMU_DUAL_OUTPUT");
    const char *tablet=getenv("GR86_QEMU_TABLET_INPUT");
    int use_ps2=!tablet && getenv("GR86_QEMU_PS2_INPUT");
    if (dual && !strcmp(dual,"1")) local_outputs=2;
    if (getenv("GR86_QEMU_VGA") && gr86_vga_open()) return 1;
    scanout_only=gr86_vga_ready() && getenv("GR86_QEMU_SCANOUT_ONLY") &&
        !getenv("GR86_SYNTHETIC_VIDEO") && !getenv("GR86_LIVE_UI");
    if (use_ps2 && gr86_ps2_open()) return 1;
    if (tablet) {
        /* usbfs must be claimed before dropping privileges. In optional
         * mode a missing device leaves a display with no tablet seat. */
        tablet_console=!strcmp(tablet,"wait");
        tablet_active=(tablet_console?gr86_tablet_wait():gr86_tablet_open())==0;
        if (tablet_console)
            dprintf(STDOUT_FILENO,"GR86_TABLET_INPUT=%d errno=%d\n",
                    tablet_active,tablet_active?0:errno);
        if (!strcmp(tablet,"optional")) {
            int error=tablet_active ? 0 : errno;
            int fd=open("/dev/kmsg",O_WRONLY|O_CLOEXEC|O_NONBLOCK);
            if (fd>=0) {
                dprintf(fd,"<5>GR86_TABLET_INPUT=%d errno=%d\n",tablet_active,error);
                close(fd);
            }
        } else if (!tablet_active) return 1;
    }
    if (getenv("GR86_QEMU_VGA") && (setgid(7000) || setuid(7000))) return 1;
    struct wl_display *display=wl_display_create();
    server_display=display;
    if (display) panel_active=gr86_panel_start(display);
    if (!display || wl_display_init_shm(display) ||
        !wl_global_create(display,&wl_compositor_interface,1,NULL,bind_compositor) ||
        !wl_global_create(display,&zwp_fullscreen_shell_v1_interface,1,NULL,bind_shell) ||
        /* The A14 nested backend prepends each parent to its output
         * list. Announce the auxiliary first so IVI display 0 is the
         * visible parent, with x=0 and the original tablet mapping. */
        (local_outputs==2 && !wl_global_create(display,&wl_output_interface,2,
                                              (void *)&output_ids[1],bind_output)) ||
        !wl_global_create(display,&wl_output_interface,2,(void *)&output_ids[0],bind_output) ||
        ((getenv("GR86_INJECT_AGREE") || getenv("GR86_INJECT_TOUCH") ||
          getenv("GR86_LIVE_UI") || tablet_active || panel_active) &&
         !wl_global_create(display,&wl_seat_interface,3,NULL,bind_seat)) ||
        wl_display_add_socket(display,"gr86-0")) return 1;
    if (getenv("GR86_LIVE_UI") && live_start()) return 1;
    if (use_ps2) {
        ps2_timer=wl_event_loop_add_timer(wl_display_get_event_loop(display),ps2_tick,NULL);
        if (!ps2_timer || wl_event_source_timer_update(ps2_timer,16)) return 1;
    }
    if (tablet_active) {
        tablet_timer=wl_event_loop_add_timer(wl_display_get_event_loop(display),tablet_tick,NULL);
        if (!tablet_timer || wl_event_source_timer_update(tablet_timer,16)) return 1;
    }
    if (getenv("GR86_INJECT_AGREE") || getenv("GR86_INJECT_TOUCH")) {
        agree_timer=wl_event_loop_add_timer(wl_display_get_event_loop(display),agree_click,NULL);
        if (!agree_timer) return 1;
    }
    if (getenv("GR86_INJECT_CARPLAY")) {
        carplay_timer=wl_event_loop_add_timer(wl_display_get_event_loop(display),carplay_click,NULL);
        if (!carplay_timer) return 1;
    }
    fputs("GR86 graphics Wayland server ready\n",stderr);
    wl_display_run(display);
    live_close();
    if (live_listener>=0) close(live_listener);
    gr86_panel_stop();
    wl_display_destroy(display);
    gr86_vga_close();
    gr86_tablet_close();
    return 0;
}
