/*
 * qnx_dual_wfd_screen_proxy_v42.c
 *
 * Dual-backend OpenWFD 1.0 + QNX Screen extension proxy for GR86 paired
 * CID (VMware SVGA portId=1) + Meter (patched VMware SVGA portId=2) operation.
 *
 * Fixes audited in v25/v41 -> v42:
 *   1. Restrict wfdCreateSourceFromImage shadow derivation strictly to primary
 *      scanout buffers ((usage & 1) != 0, pixel format 6/9, matching owner
 *      primary geometry, identity != svga_identity[owner]). Software client
 *      windows (usage=0x4, including 480x272 MIDDraw and CID SW windows) pass
 *      unmodified to the SDK and return WFD_INVALID_HANDLE (0) for Screen
 *      software compositing into fbwin-0.
 *   2. Thread-safe, atomic identity & route tracking across wfdCreateWFDEGLImagesQNX,
 *      wfdDestroyWFDEGLImagesQNX, wfdCreateSourceFromImage, and wfdDestroySource:
 *      svga_identity[owner] is captured once per backend from the first
 *      (usage & 1) allocation (count == 1 or count > 1) and never overwritten
 *      by later allocations or failed rollbacks.
 *   3. Element-wise count=1 rollback in wfdCreateWFDEGLImagesQNX when either
 *      partial SDK allocation fails (error != 0 or NULL handle returned) or
 *      route tracking runs out of capacity, preventing NULL dereference inside
 *      libHwWFDvmware.so's wfdDestroyWFDEGLImagesQNX loop.
 *   4. SDK-accurate wfdDestroyWFDEGLImagesQNX edge semantics (NULL/count<0 ->
 *      WFD_ERROR_ILLEGAL_ARGUMENT; count==0 -> WFD_ERROR_NONE), wfdDestroyPort
 *      framebuffer geometry clearing, and full handle/attrib translation for
 *      WFD_PORT_ID, WFD_PORT_BINDABLE_PIPELINE_IDS, WFD_PIPELINE_ID, and
 *      WFD_PIPELINE_PORTID (both scalar and vector queries).
 *   5. Complete Khronos Mask forwarders (wfdCreateMaskFromImage,
 *      wfdCreateMaskFromStream, wfdDestroyMask, wfdBindMaskToPipeline).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef HAVE_WF_HEADERS
#include <WF/wfd.h>
#include <WF/wfdext.h>
#include <WF/wfdplatform.h>
#else
typedef uint8_t WFDuint8;
typedef int32_t WFDint;
typedef float WFDfloat;
typedef uint32_t WFDbitfield;
typedef uint32_t WFDHandle;
typedef uint64_t WFDtime;
typedef void *WFDEGLDisplay;
typedef void *WFDEGLSync;
typedef void *WFDEGLImage;
typedef WFDHandle WFDNativeStreamType;

typedef WFDHandle WFDDevice;
typedef WFDHandle WFDEvent;
typedef WFDHandle WFDPort;
typedef WFDHandle WFDPortMode;
typedef WFDHandle WFDPipeline;
typedef WFDHandle WFDSource;
typedef WFDHandle WFDMask;

typedef uint32_t WFDboolean;
typedef uint32_t WFDErrorCode;
typedef uint32_t WFDCommitType;
typedef uint32_t WFDStringID;
typedef uint32_t WFDDeviceAttrib;
typedef uint32_t WFDEventType;
typedef uint32_t WFDEventAttrib;
typedef uint32_t WFDPortConfigAttrib;
typedef uint32_t WFDPortModeAttrib;
typedef uint32_t WFDPipelineConfigAttrib;
typedef uint32_t WFDDisplayDataFormat;
typedef uint32_t WFDTransition;
typedef uint32_t WFDTSColorFormat;

typedef struct {
    WFDint offsetX;
    WFDint offsetY;
    WFDint width;
    WFDint height;
} WFDRect;

enum {
    WFD_FALSE = 0,
    WFD_TRUE = 1,
    WFD_INVALID_HANDLE = 0
};

enum {
    WFD_ERROR_NONE = 0x0000,
    WFD_ERROR_OUT_OF_MEMORY = 0x7510,
    WFD_ERROR_ILLEGAL_ARGUMENT = 0x7511,
    WFD_ERROR_NOT_SUPPORTED = 0x7512,
    WFD_ERROR_BAD_ATTRIBUTE = 0x7513,
    WFD_ERROR_IN_USE = 0x7514,
    WFD_ERROR_BUSY = 0x7515,
    WFD_ERROR_BAD_DEVICE = 0x7516,
    WFD_ERROR_BAD_HANDLE = 0x7517,
    WFD_ERROR_INCONSISTENCY = 0x7518
};

enum {
    WFD_COMMIT_ENTIRE_DEVICE = 0x7550,
    WFD_COMMIT_ENTIRE_PORT = 0x7551,
    WFD_COMMIT_PIPELINE = 0x7552
};

enum {
    WFD_PORT_ID = 0x7620,
    WFD_PORT_BINDABLE_PIPELINE_IDS = 0x7633
};

enum {
    WFD_PIPELINE_ID = 0x7720,
    WFD_PIPELINE_PORTID = 0x7721
};
#endif

enum {
    OWNER_CID = 0,
    OWNER_METER = 1,
    BACKEND_COUNT = 2,
    PIPES_PER_BACKEND = 3
};

enum {
    PUBLIC_DEVICE_HANDLE = 1,
    PUBLIC_METER_PORT_HANDLE = 0x47525002u,
    PUBLIC_METER_MODE_HANDLE = 0x47524d02u,
    PUBLIC_METER_PIPE_BASE = 0x47526020u,
    PUBLIC_METER_SOURCE_BASE = 0x47527000u,
    PUBLIC_METER_MASK_BASE = 0x47528000u
};

enum {
    SDK_IMAGE_SIZE = 0x68,
    MAX_SPLIT_IMAGES = 128,
    MAX_IMAGE_ROUTES = 512,
    MAX_HANDLE_ROUTES = 256,
    MAX_SHADOWS = 256,
    MAX_LOG_LINES = 512
};

#define DEFAULT_METER_SDK_PATH "/dev/shmem/loaderfat/vmware/libHwWFDvmware-meter.so"

typedef struct {
    WFDEGLImage image;
    int owner;
    int width;
    int height;
    int format;
    uint32_t usage;
    uint64_t identity;
} image_route_t;

typedef struct {
    WFDHandle public_handle;
    WFDHandle native_handle;
    int owner;
} handle_route_t;

typedef struct {
    handle_route_t items[MAX_HANDLE_ROUTES];
    int count;
    uint32_t meter_serial;
    uint32_t base;
} handle_table_t;

typedef struct {
    WFDSource native_source;
    int owner;
    void *shadow_copy;
} shadow_entry_t;

typedef struct {
    uint8_t raw[SDK_IMAGE_SIZE];
} sdk_egl_image_layout_t;

/* Offsets inside libHwWFDvmware.so's 0x68-byte WFDEGLImage record */
static inline int32_t img_read_i32(const void *img, size_t off)
{
    int32_t v = 0;
    memcpy(&v, (const uint8_t *)img + off, sizeof(v));
    return v;
}

static inline uint32_t img_read_u32(const void *img, size_t off)
{
    uint32_t v = 0;
    memcpy(&v, (const uint8_t *)img + off, sizeof(v));
    return v;
}

static inline uint64_t img_read_u64(const void *img, size_t off)
{
    uint64_t v = 0;
    memcpy(&v, (const uint8_t *)img + off, sizeof(v));
    return v;
}

static inline void img_write_u64(void *img, size_t off, uint64_t v)
{
    memcpy((uint8_t *)img + off, &v, sizeof(v));
}

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static void *g_backend_libs[BACKEND_COUNT] = {NULL, NULL};
static WFDDevice g_native_device[BACKEND_COUNT] = {0, 0};
static WFDPort g_native_port[BACKEND_COUNT] = {0, 0};
static WFDPortMode g_native_mode[BACKEND_COUNT] = {0, 0};
static WFDPipeline g_native_pipe[BACKEND_COUNT][PIPES_PER_BACKEND] = {{0, 0, 0}, {0, 0, 0}};

static const WFDint g_public_port_ids[BACKEND_COUNT] = {1, 2};
static const WFDint g_native_pipe_ids[PIPES_PER_BACKEND] = {1, 2, 3};
static const WFDint g_public_pipe_ids[BACKEND_COUNT][PIPES_PER_BACKEND] = {
    {11, 12, 13},
    {2, 3, 4}
};

static uint64_t g_svga_identity[BACKEND_COUNT] = {0, 0};
static int g_has_svga_identity[BACKEND_COUNT] = {0, 0};
static WFDint g_fb_width[BACKEND_COUNT] = {0, 0};
static WFDint g_fb_height[BACKEND_COUNT] = {0, 0};

static image_route_t g_image_routes[MAX_IMAGE_ROUTES];
static int g_image_route_count = 0;

static handle_table_t g_source_table = {.count = 0, .meter_serial = 0, .base = PUBLIC_METER_SOURCE_BASE};
static handle_table_t g_mask_table = {.count = 0, .meter_serial = 0, .base = PUBLIC_METER_MASK_BASE};

static shadow_entry_t g_shadows[MAX_SHADOWS];
static int g_shadow_count = 0;

static int g_log_count = 0;
static __thread int g_last_backend = OWNER_CID;
static __thread WFDErrorCode g_local_error = WFD_ERROR_NONE;

static void proxy_log(const char *fmt, ...)
{
    const char *path = getenv("GR86_DUAL_WFD_LOG");
    int saved_errno;
    int seq;
    char buf[512];
    va_list ap;
    int n;
    int fd;

    if (!path || !path[0]) {
        return;
    }

    seq = __sync_fetch_and_add(&g_log_count, 1);
    if (seq >= MAX_LOG_LINES) {
        return;
    }

    saved_errno = errno;
    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    if (n > 0) {
        if (n >= (int)sizeof(buf)) {
            n = (int)sizeof(buf) - 1;
        }
        fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (fd >= 0) {
            ssize_t unused = write(fd, buf, (size_t)n);
            (void)unused;
            close(fd);
        }
    }
    errno = saved_errno;
}

static void *sdk_symbol_raw_locked(int owner, const char *name)
{
    void *lib;

    if (owner < 0 || owner >= BACKEND_COUNT || !name) {
        return NULL;
    }
    if (owner == OWNER_CID) {
        lib = g_backend_libs[OWNER_CID];
        return dlsym(lib ? lib : RTLD_NEXT, name);
    }
    lib = g_backend_libs[OWNER_METER];
    if (!lib) {
        return NULL;
    }
    return dlsym(lib, name);
}

#define FETCH_SDK_FN(owner, fn_var, sym_name) \
    do {                                      \
        void *sym__ = NULL;                   \
        pthread_mutex_lock(&g_lock);          \
        sym__ = sdk_symbol_raw_locked((owner), (sym_name)); \
        pthread_mutex_unlock(&g_lock);        \
        memcpy(&(fn_var), &sym__, sizeof(fn_var)); \
    } while (0)

static int valid_device(WFDDevice dev)
{
    int ok;

    if (dev != PUBLIC_DEVICE_HANDLE) {
        return 0;
    }
    pthread_mutex_lock(&g_lock);
    ok = (g_native_device[OWNER_CID] != WFD_INVALID_HANDLE &&
          g_native_device[OWNER_METER] != WFD_INVALID_HANDLE);
    pthread_mutex_unlock(&g_lock);
    return ok;
}

static void bad_handle(void)
{
    g_local_error = WFD_ERROR_BAD_HANDLE;
}

static void bad_device(void)
{
    g_local_error = WFD_ERROR_BAD_DEVICE;
}

static void set_backend(int owner)
{
    if (owner == OWNER_CID || owner == OWNER_METER) {
        g_last_backend = owner;
    }
}

static int port_owner(WFDPort port)
{
    int owner = -1;

    if (port == WFD_INVALID_HANDLE) {
        return -1;
    }
    pthread_mutex_lock(&g_lock);
    if (port == g_native_port[OWNER_CID] && g_native_port[OWNER_CID] != WFD_INVALID_HANDLE) {
        owner = OWNER_CID;
    } else if (port == PUBLIC_METER_PORT_HANDLE && g_native_port[OWNER_METER] != WFD_INVALID_HANDLE) {
        owner = OWNER_METER;
    }
    pthread_mutex_unlock(&g_lock);
    return owner;
}

static int mode_owner(WFDPortMode mode)
{
    int owner = -1;

    if (mode == WFD_INVALID_HANDLE) {
        return -1;
    }
    pthread_mutex_lock(&g_lock);
    if (mode == PUBLIC_METER_MODE_HANDLE) {
        owner = (g_native_mode[OWNER_METER] != WFD_INVALID_HANDLE) ? OWNER_METER : -1;
    } else {
        owner = OWNER_CID;
    }
    pthread_mutex_unlock(&g_lock);
    return owner;
}

static int pipe_id_to_slot(WFDint pipe_id, int *owner_out, int *slot_out)
{
    int o;
    int s;

    for (o = 0; o < BACKEND_COUNT; o++) {
        for (s = 0; s < PIPES_PER_BACKEND; s++) {
            if (g_public_pipe_ids[o][s] == pipe_id) {
                *owner_out = o;
                *slot_out = s;
                return 0;
            }
        }
    }
    return -1;
}

static int pipe_owner(WFDPipeline pipe, int *slot_out)
{
    int slot;

    if (pipe == WFD_INVALID_HANDLE) {
        return -1;
    }
    if (pipe >= PUBLIC_METER_PIPE_BASE && pipe < PUBLIC_METER_PIPE_BASE + PIPES_PER_BACKEND) {
        slot = (int)(pipe - PUBLIC_METER_PIPE_BASE);
        pthread_mutex_lock(&g_lock);
        if (g_native_pipe[OWNER_METER][slot] != WFD_INVALID_HANDLE) {
            pthread_mutex_unlock(&g_lock);
            if (slot_out) {
                *slot_out = slot;
            }
            return OWNER_METER;
        }
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    pthread_mutex_lock(&g_lock);
    for (slot = 0; slot < PIPES_PER_BACKEND; slot++) {
        if (g_native_pipe[OWNER_CID][slot] == pipe) {
            pthread_mutex_unlock(&g_lock);
            if (slot_out) {
                *slot_out = slot;
            }
            return OWNER_CID;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return -1;
}

static WFDHandle register_handle_locked(handle_table_t *tbl, int owner, WFDHandle native_h)
{
    WFDHandle pub;

    if (native_h == WFD_INVALID_HANDLE) {
        return WFD_INVALID_HANDLE;
    }
    if (owner == OWNER_CID) {
        return native_h;
    }
    if (tbl->count >= MAX_HANDLE_ROUTES) {
        return WFD_INVALID_HANDLE;
    }
    tbl->meter_serial++;
    pub = tbl->base + tbl->meter_serial;
    tbl->items[tbl->count].public_handle = pub;
    tbl->items[tbl->count].native_handle = native_h;
    tbl->items[tbl->count].owner = owner;
    tbl->count++;
    return pub;
}

static int resolve_handle_locked(const handle_table_t *tbl, WFDHandle pub, WFDHandle *native_out)
{
    int i;

    if (pub == WFD_INVALID_HANDLE) {
        return -1;
    }
    for (i = 0; i < tbl->count; i++) {
        if (tbl->items[i].public_handle == pub) {
            if (native_out) {
                *native_out = tbl->items[i].native_handle;
            }
            return tbl->items[i].owner;
        }
    }
    if (pub >= PUBLIC_METER_SOURCE_BASE) {
        /* Guard against accidental aliased CID lookalikes in Meter/Mask handle bands */
        if ((pub & 0xfffff000u) == PUBLIC_METER_SOURCE_BASE ||
            (pub & 0xfffff000u) == PUBLIC_METER_MASK_BASE) {
            return -1;
        }
    }
    if (native_out) {
        *native_out = pub;
    }
    return OWNER_CID;
}

static void forget_handle_locked(handle_table_t *tbl, WFDHandle pub)
{
    int i;

    for (i = 0; i < tbl->count; i++) {
        if (tbl->items[i].public_handle == pub) {
            tbl->count--;
            if (i < tbl->count) {
                tbl->items[i] = tbl->items[tbl->count];
            }
            memset(&tbl->items[tbl->count], 0, sizeof(tbl->items[tbl->count]));
            return;
        }
    }
}

static void free_shadows_locked(void)
{
    while (g_shadow_count > 0) {
        g_shadow_count--;
        free(g_shadows[g_shadow_count].shadow_copy);
        g_shadows[g_shadow_count].shadow_copy = NULL;
    }
    memset(g_shadows, 0, sizeof(g_shadows));
}

static void reset_all_state_locked(void)
{
    free_shadows_locked();
    memset(g_native_device, 0, sizeof(g_native_device));
    memset(g_native_port, 0, sizeof(g_native_port));
    memset(g_native_mode, 0, sizeof(g_native_mode));
    memset(g_native_pipe, 0, sizeof(g_native_pipe));
    memset(g_svga_identity, 0, sizeof(g_svga_identity));
    memset(g_has_svga_identity, 0, sizeof(g_has_svga_identity));
    memset(g_fb_width, 0, sizeof(g_fb_width));
    memset(g_fb_height, 0, sizeof(g_fb_height));
    memset(g_image_routes, 0, sizeof(g_image_routes));
    g_image_route_count = 0;
    memset(&g_source_table.items, 0, sizeof(g_source_table.items));
    g_source_table.count = 0;
    memset(&g_mask_table.items, 0, sizeof(g_mask_table.items));
    g_mask_table.count = 0;
}

static void track_shadow_locked(int owner, WFDSource native_source, void *shadow_copy)
{
    if (!shadow_copy || native_source == WFD_INVALID_HANDLE) {
        free(shadow_copy);
        return;
    }
    if (g_shadow_count >= MAX_SHADOWS) {
        free(shadow_copy);
        return;
    }
    g_shadows[g_shadow_count].native_source = native_source;
    g_shadows[g_shadow_count].owner = owner;
    g_shadows[g_shadow_count].shadow_copy = shadow_copy;
    g_shadow_count++;
}

static void release_shadow_for_source_locked(int owner, WFDSource native_source)
{
    int i;

    for (i = 0; i < g_shadow_count; i++) {
        if (g_shadows[i].owner == owner && g_shadows[i].native_source == native_source) {
            free(g_shadows[i].shadow_copy);
            g_shadow_count--;
            if (i < g_shadow_count) {
                g_shadows[i] = g_shadows[g_shadow_count];
            }
            memset(&g_shadows[g_shadow_count], 0, sizeof(g_shadows[g_shadow_count]));
            return;
        }
    }
}

static int find_image_route_idx_locked(WFDEGLImage img)
{
    int i;

    for (i = 0; i < g_image_route_count; i++) {
        if (g_image_routes[i].image == img) {
            return i;
        }
    }
    return -1;
}

static int remember_images_locked(int owner, WFDint count, const WFDEGLImage *images,
                                  WFDint width, WFDint height, WFDint format, uint32_t usage)
{
    int i;
    int existing = 0;

    if (count <= 0 || !images) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        if (!images[i]) {
            return 0;
        }
        if (find_image_route_idx_locked(images[i]) >= 0) {
            existing++;
        }
    }
    if (g_image_route_count + (count - existing) > MAX_IMAGE_ROUTES) {
        return 0;
    }

    for (i = 0; i < count; i++) {
        int idx = find_image_route_idx_locked(images[i]);
        uint64_t id = img_read_u64(images[i], 0x28);
        if (idx < 0) {
            idx = g_image_route_count++;
        }
        g_image_routes[idx].image = images[i];
        g_image_routes[idx].owner = owner;
        g_image_routes[idx].width = width;
        g_image_routes[idx].height = height;
        g_image_routes[idx].format = format;
        g_image_routes[idx].usage = usage;
        g_image_routes[idx].identity = id;

        if ((usage & 1u) != 0 && !g_has_svga_identity[owner]) {
            g_svga_identity[owner] = id;
            g_has_svga_identity[owner] = 1;
        }
    }

    if ((usage & 1u) != 0 && width > 0 && height > 0 && g_fb_width[owner] == 0) {
        g_fb_width[owner] = width;
        g_fb_height[owner] = height;
    }
    return 1;
}

static int owner_of_images_locked(WFDint count, const WFDEGLImage *images)
{
    int i;
    int owner = -1;

    if (count <= 0 || !images) {
        return -1;
    }
    for (i = 0; i < count; i++) {
        int idx;
        if (!images[i]) {
            return -1;
        }
        idx = find_image_route_idx_locked(images[i]);
        if (idx < 0) {
            return -1;
        }
        if (owner < 0) {
            owner = g_image_routes[idx].owner;
        } else if (g_image_routes[idx].owner != owner) {
            return -1;
        }
    }
    return owner;
}

static void forget_images_locked(WFDint count, const WFDEGLImage *images)
{
    int i;

    if (count <= 0 || !images) {
        return;
    }
    for (i = 0; i < count; i++) {
        int idx = find_image_route_idx_locked(images[i]);
        if (idx >= 0) {
            g_image_route_count--;
            if (idx < g_image_route_count) {
                g_image_routes[idx] = g_image_routes[g_image_route_count];
            }
            memset(&g_image_routes[g_image_route_count], 0, sizeof(g_image_routes[g_image_route_count]));
        }
    }
}

static int matches_owner_geometry_locked(int owner, int32_t w, int32_t h)
{
    WFDint fbw = g_fb_width[owner];
    WFDint fbh = g_fb_height[owner];

    if (fbw <= 0 || fbh <= 0) {
        return 1;
    }
    if ((w == fbw && h == fbh) || (w == fbh && h == fbw)) {
        return 1;
    }
    return 0;
}

static void *build_primary_shadow_locked(int owner, int slot, WFDEGLImage image)
{
    int32_t w;
    int32_t h;
    int32_t fmt;
    uint32_t usage;
    uint64_t identity;
    void *copy;

    if (!image || slot != 0 || owner < 0 || owner >= BACKEND_COUNT) {
        return NULL;
    }
    if (!g_has_svga_identity[owner]) {
        return NULL;
    }

    w = img_read_i32(image, 0x00);
    h = img_read_i32(image, 0x04);
    fmt = img_read_i32(image, 0x08);
    usage = img_read_u32(image, 0x0c);
    identity = img_read_u64(image, 0x28);

    /*
     * CRITICAL GUARD:
     * Software client window buffers carry usage=0x4 ((usage & 1) == 0).
     * Never forge primary SVGA identity onto non-primary buffers: Screen expects
     * wfdCreateSourceFromImage to fail (0) on usage=0x4 so it composites client
     * content into fbwin-0 instead of scanning out raw client shm as primary.
     */
    if ((usage & 1u) == 0) {
        return NULL;
    }
    if (fmt != 6 && fmt != 9) {
        return NULL;
    }
    if (!matches_owner_geometry_locked(owner, w, h)) {
        return NULL;
    }
    if (identity == g_svga_identity[owner]) {
        return NULL;
    }

    copy = malloc(SDK_IMAGE_SIZE);
    if (!copy) {
        return NULL;
    }
    memcpy(copy, image, SDK_IMAGE_SIZE);
    img_write_u64(copy, 0x28, g_svga_identity[owner]);
    return copy;
}

typedef WFDErrorCode (*sdk_destroy_images_fn)(WFDDevice, WFDint, WFDEGLImage *);

static void rollback_allocated_images(sdk_destroy_images_fn destroy_fn, WFDDevice native_dev,
                                      WFDint count, WFDEGLImage *images)
{
    WFDint i;

    for (i = 0; i < count; i++) {
        if (images[i]) {
            if (destroy_fn) {
                WFDEGLImage single = images[i];
                destroy_fn(native_dev, 1, &single);
            }
            images[i] = NULL;
        }
    }
}

/* ==================== Public OpenWFD + QNX Exports ==================== */

WFDint wfdEnumerateDevices(WFDint *deviceIds, WFDint deviceIdsCount, const WFDint *filterList)
{
    (void)filterList;
    if (deviceIds) {
        if (deviceIdsCount <= 0) {
            return 0;
        }
        deviceIds[0] = PUBLIC_DEVICE_HANDLE;
    }
    proxy_log("[wfd-proxy-v42] wfdEnumerateDevices count=%d\n", deviceIdsCount);
    return 1;
}

WFDDevice wfdCreateDevice(WFDint deviceId, const WFDint *attribList)
{
    const char *cid_path = getenv("GR86_DUAL_WFD_CID_LIB");
    const char *meter_path = getenv("GR86_DUAL_WFD_METER_LIB");
    void *cid_lib = NULL;
    void *meter_lib = NULL;
    WFDDevice (*cid_create)(WFDint, const WFDint *) = NULL;
    WFDDevice (*meter_create)(WFDint, const WFDint *) = NULL;
    WFDint (*meter_enum_ports)(WFDDevice, WFDint *, WFDint, const WFDint *) = NULL;
    void (*cid_destroy)(WFDDevice) = NULL;
    void (*meter_destroy)(WFDDevice) = NULL;
    WFDDevice dev0 = WFD_INVALID_HANDLE;
    WFDDevice dev1 = WFD_INVALID_HANDLE;
    WFDint meter_port_id = 0;
    WFDint meter_port_cnt = 0;

    if (deviceId != PUBLIC_DEVICE_HANDLE) {
        g_local_error = WFD_ERROR_ILLEGAL_ARGUMENT;
        return WFD_INVALID_HANDLE;
    }
    if (!meter_path || !meter_path[0]) {
        meter_path = DEFAULT_METER_SDK_PATH;
    }

    if (cid_path && cid_path[0]) {
        cid_lib = dlopen(cid_path, RTLD_LOCAL | RTLD_NOW);
        if (!cid_lib) {
            proxy_log("[wfd-proxy-v42] dlopen cid failed: %s\n", dlerror());
            return WFD_INVALID_HANDLE;
        }
    }
    meter_lib = dlopen(meter_path, RTLD_LOCAL | RTLD_NOW);
    if (!meter_lib) {
        proxy_log("[wfd-proxy-v42] dlopen meter failed (%s): %s\n", meter_path, dlerror());
        if (cid_lib) {
            dlclose(cid_lib);
        }
        return WFD_INVALID_HANDLE;
    }

    {
        void *s0 = dlsym(cid_lib ? cid_lib : RTLD_NEXT, "wfdCreateDevice");
        void *s1 = dlsym(meter_lib, "wfdCreateDevice");
        void *s2 = dlsym(meter_lib, "wfdEnumeratePorts");
        void *d0 = dlsym(cid_lib ? cid_lib : RTLD_NEXT, "wfdDestroyDevice");
        void *d1 = dlsym(meter_lib, "wfdDestroyDevice");
        memcpy(&cid_create, &s0, sizeof(cid_create));
        memcpy(&meter_create, &s1, sizeof(meter_create));
        memcpy(&meter_enum_ports, &s2, sizeof(meter_enum_ports));
        memcpy(&cid_destroy, &d0, sizeof(cid_destroy));
        memcpy(&meter_destroy, &d1, sizeof(meter_destroy));
    }

    if (!cid_create || !meter_create || !meter_enum_ports) {
        proxy_log("[wfd-proxy-v42] missing wfdCreateDevice/wfdEnumeratePorts\n");
        goto fail;
    }

    dev0 = cid_create(1, attribList);
    dev1 = meter_create(1, attribList);
    if (dev0 == WFD_INVALID_HANDLE || dev1 == WFD_INVALID_HANDLE) {
        proxy_log("[wfd-proxy-v42] backend wfdCreateDevice failed dev0=%u dev1=%u\n", dev0, dev1);
        goto fail;
    }

    meter_port_cnt = meter_enum_ports(dev1, &meter_port_id, 1, NULL);
    if (meter_port_cnt != 1 || meter_port_id != 2) {
        proxy_log("[wfd-proxy-v42] meter port validation failed cnt=%d id=%d\n",
                  meter_port_cnt, meter_port_id);
        goto fail;
    }

    pthread_mutex_lock(&g_lock);
    reset_all_state_locked();
    if (g_backend_libs[OWNER_METER]) {
        dlclose(g_backend_libs[OWNER_METER]);
    }
    if (g_backend_libs[OWNER_CID]) {
        dlclose(g_backend_libs[OWNER_CID]);
    }
    g_backend_libs[OWNER_CID] = cid_lib;
    g_backend_libs[OWNER_METER] = meter_lib;
    g_native_device[OWNER_CID] = dev0;
    g_native_device[OWNER_METER] = dev1;
    pthread_mutex_unlock(&g_lock);

    set_backend(OWNER_CID);
    g_local_error = WFD_ERROR_NONE;
    proxy_log("[wfd-proxy-v42] wfdCreateDevice ok dev0=%u dev1=%u\n", dev0, dev1);
    return PUBLIC_DEVICE_HANDLE;

fail:
    if (dev0 != WFD_INVALID_HANDLE && cid_destroy) {
        cid_destroy(dev0);
    }
    if (dev1 != WFD_INVALID_HANDLE && meter_destroy) {
        meter_destroy(dev1);
    }
    if (meter_lib) {
        dlclose(meter_lib);
    }
    if (cid_lib) {
        dlclose(cid_lib);
    }
    return WFD_INVALID_HANDLE;
}

WFDErrorCode wfdDestroyDevice(WFDDevice device)
{
    WFDErrorCode (*fn0)(WFDDevice) = NULL;
    WFDErrorCode (*fn1)(WFDDevice) = NULL;
    WFDDevice dev0;
    WFDDevice dev1;
    void *lib0;
    void *lib1;
    WFDErrorCode e0 = WFD_ERROR_NONE;
    WFDErrorCode e1 = WFD_ERROR_NONE;

    if (!valid_device(device)) {
        bad_device();
        return WFD_ERROR_BAD_DEVICE;
    }

    pthread_mutex_lock(&g_lock);
    dev0 = g_native_device[OWNER_CID];
    dev1 = g_native_device[OWNER_METER];
    lib0 = g_backend_libs[OWNER_CID];
    lib1 = g_backend_libs[OWNER_METER];
    {
        void *s0 = sdk_symbol_raw_locked(OWNER_CID, "wfdDestroyDevice");
        void *s1 = sdk_symbol_raw_locked(OWNER_METER, "wfdDestroyDevice");
        memcpy(&fn0, &s0, sizeof(fn0));
        memcpy(&fn1, &s1, sizeof(fn1));
    }
    reset_all_state_locked();
    g_backend_libs[OWNER_CID] = NULL;
    g_backend_libs[OWNER_METER] = NULL;
    pthread_mutex_unlock(&g_lock);

    if (dev0 != WFD_INVALID_HANDLE && fn0) {
        e0 = fn0(dev0);
    }
    if (dev1 != WFD_INVALID_HANDLE && fn1) {
        e1 = fn1(dev1);
    }
    if (lib1) {
        dlclose(lib1);
    }
    if (lib0) {
        dlclose(lib0);
    }
    g_local_error = WFD_ERROR_NONE;
    proxy_log("[wfd-proxy-v42] wfdDestroyDevice e0=0x%x e1=0x%x\n", e0, e1);
    return (e0 != WFD_ERROR_NONE) ? e0 : e1;
}

WFDErrorCode wfdGetError(WFDDevice device)
{
    WFDErrorCode err;
    int owner;
    WFDDevice ndev;
    WFDErrorCode (*fn)(WFDDevice) = NULL;

    if (g_local_error != WFD_ERROR_NONE) {
        err = g_local_error;
        g_local_error = WFD_ERROR_NONE;
        proxy_log("[wfd-proxy-v42] wfdGetError local=0x%x\n", err);
        return err;
    }
    if (!valid_device(device)) {
        return WFD_ERROR_BAD_DEVICE;
    }
    owner = g_last_backend;
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);
    FETCH_SDK_FN(owner, fn, "wfdGetError");
    err = fn ? fn(ndev) : WFD_ERROR_NOT_SUPPORTED;
    proxy_log("[wfd-proxy-v42] wfdGetError owner=%d ret=0x%x\n", owner, err);
    return err;
}

WFDboolean wfdIsExtensionSupported(WFDDevice device, const char *string)
{
    int owner;
    WFDDevice ndev;
    WFDboolean (*fn)(WFDDevice, const char *) = NULL;

    if (!valid_device(device)) {
        bad_device();
        return WFD_FALSE;
    }
    owner = g_last_backend;
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);
    FETCH_SDK_FN(owner, fn, "wfdIsExtensionSupported");
    return fn ? fn(ndev, string) : WFD_FALSE;
}

WFDint wfdGetStrings(WFDDevice device, WFDStringID name, const char **strings, WFDint stringsCount)
{
    int owner;
    WFDDevice ndev;
    WFDint (*fn)(WFDDevice, WFDStringID, const char **, WFDint) = NULL;

    if (!valid_device(device)) {
        bad_device();
        return 0;
    }
    owner = g_last_backend;
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);
    FETCH_SDK_FN(owner, fn, "wfdGetStrings");
    return fn ? fn(ndev, name, strings, stringsCount) : 0;
}

WFDint wfdGetDeviceAttribi(WFDDevice device, WFDDeviceAttrib attrib)
{
    int owner;
    WFDDevice ndev;
    WFDint (*fn)(WFDDevice, WFDDeviceAttrib) = NULL;

    if (!valid_device(device)) {
        bad_device();
        return 0;
    }
    owner = g_last_backend;
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);
    FETCH_SDK_FN(owner, fn, "wfdGetDeviceAttribi");
    return fn ? fn(ndev, attrib) : 0;
}

void wfdSetDeviceAttribi(WFDDevice device, WFDDeviceAttrib attrib, WFDint value)
{
    int owner;
    void (*fn)(WFDDevice, WFDDeviceAttrib, WFDint) = NULL;

    if (!valid_device(device)) {
        bad_device();
        return;
    }
    for (owner = 0; owner < BACKEND_COUNT; owner++) {
        WFDDevice ndev;
        pthread_mutex_lock(&g_lock);
        ndev = g_native_device[owner];
        pthread_mutex_unlock(&g_lock);
        FETCH_SDK_FN(owner, fn, "wfdSetDeviceAttribi");
        if (fn) {
            fn(ndev, attrib, value);
        }
    }
}

WFDEvent wfdCreateEvent(WFDDevice device, const WFDint *attribList)
{
    int owner;
    WFDDevice ndev;
    WFDEvent (*fn)(WFDDevice, const WFDint *) = NULL;

    if (!valid_device(device)) {
        bad_device();
        return WFD_INVALID_HANDLE;
    }
    owner = g_last_backend;
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);
    FETCH_SDK_FN(owner, fn, "wfdCreateEvent");
    return fn ? fn(ndev, attribList) : WFD_INVALID_HANDLE;
}

void wfdDestroyEvent(WFDDevice device, WFDEvent event)
{
    int owner;
    WFDDevice ndev;
    void (*fn)(WFDDevice, WFDEvent) = NULL;

    if (!valid_device(device)) {
        bad_device();
        return;
    }
    owner = g_last_backend;
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);
    FETCH_SDK_FN(owner, fn, "wfdDestroyEvent");
    if (fn) {
        fn(ndev, event);
    }
}

WFDint wfdGetEventAttribi(WFDDevice device, WFDEvent event, WFDEventAttrib attrib)
{
    int owner;
    WFDDevice ndev;
    WFDint (*fn)(WFDDevice, WFDEvent, WFDEventAttrib) = NULL;

    if (!valid_device(device)) {
        bad_device();
        return 0;
    }
    owner = g_last_backend;
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);
    FETCH_SDK_FN(owner, fn, "wfdGetEventAttribi");
    return fn ? fn(ndev, event, attrib) : 0;
}

WFDEventType wfdDeviceEventWait(WFDDevice device, WFDEvent event, WFDtime timeout)
{
    int owner;
    WFDDevice ndev;
    WFDEventType (*fn)(WFDDevice, WFDEvent, WFDtime) = NULL;

    if (!valid_device(device)) {
        bad_device();
        return 0;
    }
    owner = g_last_backend;
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);
    FETCH_SDK_FN(owner, fn, "wfdDeviceEventWait");
    return fn ? fn(ndev, event, timeout) : 0;
}

void wfdDeviceEventAsync(WFDDevice device, WFDEvent event, WFDEGLDisplay display, WFDEGLSync sync)
{
    int owner;
    WFDDevice ndev;
    void (*fn)(WFDDevice, WFDEvent, WFDEGLDisplay, WFDEGLSync) = NULL;

    if (!valid_device(device)) {
        bad_device();
        return;
    }
    owner = g_last_backend;
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);
    FETCH_SDK_FN(owner, fn, "wfdDeviceEventAsync");
    if (fn) {
        fn(ndev, event, display, sync);
    }
}

void wfdDeviceEventFilter(WFDDevice device, WFDEvent event, const WFDEventType *filter)
{
    int owner;
    WFDDevice ndev;
    void (*fn)(WFDDevice, WFDEvent, const WFDEventType *) = NULL;

    if (!valid_device(device)) {
        bad_device();
        return;
    }
    owner = g_last_backend;
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);
    FETCH_SDK_FN(owner, fn, "wfdDeviceEventFilter");
    if (fn) {
        fn(ndev, event, filter);
    }
}

WFDint wfdEnumeratePorts(WFDDevice device, WFDint *portIds, WFDint portIdsCount, const WFDint *filterList)
{
    WFDint (*fn0)(WFDDevice, WFDint *, WFDint, const WFDint *) = NULL;
    WFDint (*fn1)(WFDDevice, WFDint *, WFDint, const WFDint *) = NULL;
    WFDDevice dev0, dev1;
    WFDint p0 = 0, p1 = 0, n0 = 0, n1 = 0;

    (void)filterList;
    if (!valid_device(device)) {
        bad_device();
        return 0;
    }
    pthread_mutex_lock(&g_lock);
    dev0 = g_native_device[OWNER_CID];
    dev1 = g_native_device[OWNER_METER];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(OWNER_CID, fn0, "wfdEnumeratePorts");
    FETCH_SDK_FN(OWNER_METER, fn1, "wfdEnumeratePorts");
    if (!fn0 || !fn1) {
        return 0;
    }
    n0 = fn0(dev0, &p0, 1, NULL);
    n1 = fn1(dev1, &p1, 1, NULL);
    if (n0 != 1 || n1 != 1 || p0 != 1 || p1 != 2) {
        g_local_error = WFD_ERROR_INCONSISTENCY;
        return 0;
    }

    if (!portIds) {
        return BACKEND_COUNT;
    }
    if (portIdsCount <= 0) {
        g_local_error = WFD_ERROR_ILLEGAL_ARGUMENT;
        return 0;
    }
    {
        WFDint written = 0;
        if (written < portIdsCount) {
            portIds[written++] = g_public_port_ids[OWNER_CID];
        }
        if (written < portIdsCount) {
            portIds[written++] = g_public_port_ids[OWNER_METER];
        }
        proxy_log("[wfd-proxy-v42] wfdEnumeratePorts count=%d written=%d\n", portIdsCount, written);
        return written;
    }
}

WFDPort wfdCreatePort(WFDDevice device, WFDint portId, const WFDint *attribList)
{
    int owner;
    WFDint sdk_port_id;
    WFDDevice ndev;
    WFDPort (*fn)(WFDDevice, WFDint, const WFDint *) = NULL;
    WFDPort native_p;

    if (!valid_device(device)) {
        bad_device();
        return WFD_INVALID_HANDLE;
    }
    if (portId == g_public_port_ids[OWNER_CID]) {
        owner = OWNER_CID;
        sdk_port_id = 1;
    } else if (portId == g_public_port_ids[OWNER_METER]) {
        owner = OWNER_METER;
        sdk_port_id = 2;
    } else {
        g_local_error = WFD_ERROR_ILLEGAL_ARGUMENT;
        return WFD_INVALID_HANDLE;
    }

    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);
    FETCH_SDK_FN(owner, fn, "wfdCreatePort");
    if (!fn) {
        return WFD_INVALID_HANDLE;
    }
    set_backend(owner);
    native_p = fn(ndev, sdk_port_id, attribList);
    if (native_p == WFD_INVALID_HANDLE) {
        return WFD_INVALID_HANDLE;
    }

    pthread_mutex_lock(&g_lock);
    g_native_port[owner] = native_p;
    pthread_mutex_unlock(&g_lock);

    {
        WFDPort pub = (owner == OWNER_CID) ? native_p : PUBLIC_METER_PORT_HANDLE;
        proxy_log("[wfd-proxy-v42] wfdCreatePort portId=%d owner=%d native=%u pub=0x%x\n",
                  portId, owner, native_p, pub);
        return pub;
    }
}

void wfdDestroyPort(WFDDevice device, WFDPort port)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    void (*fn)(WFDDevice, WFDPort) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    g_native_port[owner] = WFD_INVALID_HANDLE;
    g_native_mode[owner] = WFD_INVALID_HANDLE;
    g_fb_width[owner] = 0;
    g_fb_height[owner] = 0;
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdDestroyPort");
    set_backend(owner);
    if (fn && nport != WFD_INVALID_HANDLE) {
        fn(ndev, nport);
    }
    proxy_log("[wfd-proxy-v42] wfdDestroyPort owner=%d\n", owner);
}

WFDint wfdGetPortModes(WFDDevice device, WFDPort port, WFDPortMode *modes, WFDint modesCount)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    WFDint (*fn)(WFDDevice, WFDPort, WFDPortMode *, WFDint) = NULL;
    WFDint n;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return 0;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPortModes");
    set_backend(owner);
    n = fn ? fn(ndev, nport, modes, modesCount) : 0;
    if (owner == OWNER_METER && modes && n > 0) {
        pthread_mutex_lock(&g_lock);
        g_native_mode[OWNER_METER] = modes[0];
        pthread_mutex_unlock(&g_lock);
        modes[0] = PUBLIC_METER_MODE_HANDLE;
    }
    proxy_log("[wfd-proxy-v42] wfdGetPortModes owner=%d ret=%d\n", owner, n);
    return n;
}

WFDint wfdGetPortModeAttribi(WFDDevice device, WFDPort port, WFDPortMode mode, WFDPortModeAttrib attrib)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    WFDPortMode nmode;
    WFDint (*fn)(WFDDevice, WFDPort, WFDPortMode, WFDPortModeAttrib) = NULL;

    if (!valid_device(device) || owner < 0 || mode_owner(mode) != owner) {
        bad_handle();
        return 0;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    nmode = (owner == OWNER_METER) ? g_native_mode[OWNER_METER] : mode;
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPortModeAttribi");
    set_backend(owner);
    return fn ? fn(ndev, nport, nmode, attrib) : 0;
}

WFDfloat wfdGetPortModeAttribf(WFDDevice device, WFDPort port, WFDPortMode mode, WFDPortModeAttrib attrib)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    WFDPortMode nmode;
    WFDfloat (*fn)(WFDDevice, WFDPort, WFDPortMode, WFDPortModeAttrib) = NULL;

    if (!valid_device(device) || owner < 0 || mode_owner(mode) != owner) {
        bad_handle();
        return 0.0f;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    nmode = (owner == OWNER_METER) ? g_native_mode[OWNER_METER] : mode;
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPortModeAttribf");
    set_backend(owner);
    return fn ? fn(ndev, nport, nmode, attrib) : 0.0f;
}

void wfdSetPortMode(WFDDevice device, WFDPort port, WFDPortMode mode)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    WFDPortMode nmode;
    void (*fn)(WFDDevice, WFDPort, WFDPortMode) = NULL;

    if (!valid_device(device) || owner < 0 || mode_owner(mode) != owner) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    nmode = (owner == OWNER_METER) ? g_native_mode[OWNER_METER] : mode;
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdSetPortMode");
    set_backend(owner);
    if (fn) {
        fn(ndev, nport, nmode);
    }
}

WFDPortMode wfdGetCurrentPortMode(WFDDevice device, WFDPort port)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    WFDPortMode (*fn)(WFDDevice, WFDPort) = NULL;
    WFDPortMode ret;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return WFD_INVALID_HANDLE;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetCurrentPortMode");
    set_backend(owner);
    ret = fn ? fn(ndev, nport) : WFD_INVALID_HANDLE;
    if (owner == OWNER_METER && ret != WFD_INVALID_HANDLE) {
        pthread_mutex_lock(&g_lock);
        g_native_mode[OWNER_METER] = ret;
        pthread_mutex_unlock(&g_lock);
        return PUBLIC_METER_MODE_HANDLE;
    }
    return ret;
}

WFDint wfdGetPortAttribi(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    WFDint (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib) = NULL;
    WFDint val;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return 0;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPortAttribi");
    set_backend(owner);
    val = fn ? fn(ndev, nport, attrib) : 0;
    if (attrib == WFD_PORT_ID) {
        val = g_public_port_ids[owner];
    }
    return val;
}

void wfdGetPortAttribiv(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib,
                      WFDint count, WFDint *value)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    void (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib, WFDint, WFDint *) = NULL;
    WFDint i;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPortAttribiv");
    set_backend(owner);
    if (!fn) {
        return;
    }
    fn(ndev, nport, attrib, count, value);
    if (!value || count <= 0) {
        return;
    }
    if (attrib == WFD_PORT_ID) {
        value[0] = g_public_port_ids[owner];
    } else if (attrib == WFD_PORT_BINDABLE_PIPELINE_IDS) {
        WFDint limit = count < PIPES_PER_BACKEND ? count : PIPES_PER_BACKEND;
        for (i = 0; i < limit; i++) {
            if (value[i] != g_native_pipe_ids[i]) {
                g_local_error = WFD_ERROR_INCONSISTENCY;
                return;
            }
            value[i] = g_public_pipe_ids[owner][i];
        }
    }
}

WFDfloat wfdGetPortAttribf(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    WFDfloat (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return 0.0f;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPortAttribf");
    set_backend(owner);
    return fn ? fn(ndev, nport, attrib) : 0.0f;
}

void wfdGetPortAttribfv(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib,
                      WFDint count, WFDfloat *value)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    void (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib, WFDint, WFDfloat *) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPortAttribfv");
    set_backend(owner);
    if (fn) {
        fn(ndev, nport, attrib, count, value);
    }
}

void wfdSetPortAttribi(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib, WFDint value)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    void (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib, WFDint) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdSetPortAttribi");
    set_backend(owner);
    if (fn) {
        fn(ndev, nport, attrib, value);
    }
}

void wfdSetPortAttribf(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib, WFDfloat value)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    void (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib, WFDfloat) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdSetPortAttribf");
    set_backend(owner);
    if (fn) {
        fn(ndev, nport, attrib, value);
    }
}

void wfdSetPortAttribiv(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib,
                      WFDint count, const WFDint *value)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    void (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib, WFDint, const WFDint *) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdSetPortAttribiv");
    set_backend(owner);
    if (fn) {
        fn(ndev, nport, attrib, count, value);
    }
}

void wfdSetPortAttribfv(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib,
                      WFDint count, const WFDfloat *value)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    void (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib, WFDint, const WFDfloat *) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdSetPortAttribfv");
    set_backend(owner);
    if (fn) {
        fn(ndev, nport, attrib, count, value);
    }
}

WFDint wfdGetDisplayDataFormats(WFDDevice device, WFDPort port, WFDDisplayDataFormat *format,
                                WFDint formatCount)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    WFDint (*fn)(WFDDevice, WFDPort, WFDDisplayDataFormat *, WFDint) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return 0;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetDisplayDataFormats");
    set_backend(owner);
    return fn ? fn(ndev, nport, format, formatCount) : 0;
}

WFDint wfdGetDisplayData(WFDDevice device, WFDPort port, WFDDisplayDataFormat format,
                         WFDuint8 *data, WFDint dataCount)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    WFDint (*fn)(WFDDevice, WFDPort, WFDDisplayDataFormat, WFDuint8 *, WFDint) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return 0;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetDisplayData");
    set_backend(owner);
    return fn ? fn(ndev, nport, format, data, dataCount) : 0;
}

WFDint wfdEnumeratePipelines(WFDDevice device, WFDint *pipelineIds, WFDint pipelineIdsCount,
                             const WFDint *filterList)
{
    const WFDint total = BACKEND_COUNT * PIPES_PER_BACKEND;
    int o;
    int s;
    WFDint written = 0;

    (void)filterList;
    if (!valid_device(device)) {
        bad_device();
        return 0;
    }
    if (!pipelineIds) {
        return total;
    }
    if (pipelineIdsCount <= 0) {
        g_local_error = WFD_ERROR_ILLEGAL_ARGUMENT;
        return 0;
    }
    for (o = 0; o < BACKEND_COUNT; o++) {
        for (s = 0; s < PIPES_PER_BACKEND; s++) {
            if (written < pipelineIdsCount) {
                pipelineIds[written++] = g_public_pipe_ids[o][s];
            }
        }
    }
    return written;
}

WFDPipeline wfdCreatePipeline(WFDDevice device, WFDint pipelineId, const WFDint *attribList)
{
    int owner = -1;
    int slot = -1;
    WFDDevice ndev;
    WFDPipeline (*fn)(WFDDevice, WFDint, const WFDint *) = NULL;
    WFDPipeline npipe;

    if (!valid_device(device)) {
        bad_device();
        return WFD_INVALID_HANDLE;
    }
    if (pipe_id_to_slot(pipelineId, &owner, &slot) < 0) {
        g_local_error = WFD_ERROR_ILLEGAL_ARGUMENT;
        return WFD_INVALID_HANDLE;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdCreatePipeline");
    if (!fn) {
        return WFD_INVALID_HANDLE;
    }
    set_backend(owner);
    npipe = fn(ndev, g_native_pipe_ids[slot], attribList);
    if (npipe == WFD_INVALID_HANDLE) {
        return WFD_INVALID_HANDLE;
    }

    pthread_mutex_lock(&g_lock);
    g_native_pipe[owner][slot] = npipe;
    pthread_mutex_unlock(&g_lock);

    {
        WFDPipeline pub = (owner == OWNER_CID) ? npipe : (PUBLIC_METER_PIPE_BASE + (WFDPipeline)slot);
        proxy_log("[wfd-proxy-v42] wfdCreatePipeline id=%d owner=%d slot=%d pub=0x%x\n",
                  pipelineId, owner, slot, pub);
        return pub;
    }
}

void wfdDestroyPipeline(WFDDevice device, WFDPipeline pipeline)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    void (*fn)(WFDDevice, WFDPipeline) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    g_native_pipe[owner][slot] = WFD_INVALID_HANDLE;
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdDestroyPipeline");
    set_backend(owner);
    if (fn && npipe != WFD_INVALID_HANDLE) {
        fn(ndev, npipe);
    }
}

WFDint wfdGetPipelineAttribi(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    WFDint (*fn)(WFDDevice, WFDPipeline, WFDPipelineConfigAttrib) = NULL;
    WFDint val;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return 0;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPipelineAttribi");
    set_backend(owner);
    val = fn ? fn(ndev, npipe, attrib) : 0;
    if (attrib == WFD_PIPELINE_ID) {
        val = g_public_pipe_ids[owner][slot];
    } else if (attrib == WFD_PIPELINE_PORTID) {
        val = g_public_port_ids[owner];
    }
    return val;
}

void wfdGetPipelineAttribiv(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib,
                          WFDint count, WFDint *value)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    void (*fn)(WFDDevice, WFDPipeline, WFDPipelineConfigAttrib, WFDint, WFDint *) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPipelineAttribiv");
    set_backend(owner);
    if (!fn) {
        return;
    }
    fn(ndev, npipe, attrib, count, value);
    if (value && count > 0) {
        if (attrib == WFD_PIPELINE_ID) {
            value[0] = g_public_pipe_ids[owner][slot];
        } else if (attrib == WFD_PIPELINE_PORTID) {
            value[0] = g_public_port_ids[owner];
        }
    }
}

WFDfloat wfdGetPipelineAttribf(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    WFDfloat (*fn)(WFDDevice, WFDPipeline, WFDPipelineConfigAttrib) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return 0.0f;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPipelineAttribf");
    set_backend(owner);
    return fn ? fn(ndev, npipe, attrib) : 0.0f;
}

void wfdGetPipelineAttribfv(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib,
                          WFDint count, WFDfloat *value)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    void (*fn)(WFDDevice, WFDPipeline, WFDPipelineConfigAttrib, WFDint, WFDfloat *) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPipelineAttribfv");
    set_backend(owner);
    if (fn) {
        fn(ndev, npipe, attrib, count, value);
    }
}

void wfdSetPipelineAttribi(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib,
                          WFDint value)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    void (*fn)(WFDDevice, WFDPipeline, WFDPipelineConfigAttrib, WFDint) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdSetPipelineAttribi");
    set_backend(owner);
    if (fn) {
        fn(ndev, npipe, attrib, value);
    }
}

void wfdSetPipelineAttribf(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib,
                          WFDfloat value)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    void (*fn)(WFDDevice, WFDPipeline, WFDPipelineConfigAttrib, WFDfloat) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdSetPipelineAttribf");
    set_backend(owner);
    if (fn) {
        fn(ndev, npipe, attrib, value);
    }
}

void wfdSetPipelineAttribiv(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib,
                          WFDint count, const WFDint *value)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    void (*fn)(WFDDevice, WFDPipeline, WFDPipelineConfigAttrib, WFDint, const WFDint *) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdSetPipelineAttribiv");
    set_backend(owner);
    if (fn) {
        fn(ndev, npipe, attrib, count, value);
    }
}

void wfdSetPipelineAttribfv(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib,
                          WFDint count, const WFDfloat *value)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    void (*fn)(WFDDevice, WFDPipeline, WFDPipelineConfigAttrib, WFDint, const WFDfloat *) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdSetPipelineAttribfv");
    set_backend(owner);
    if (fn) {
        fn(ndev, npipe, attrib, count, value);
    }
}

WFDint wfdGetPipelineLayerOrder(WFDDevice device, WFDPort port, WFDPipeline pipeline)
{
    int slot = -1;
    int p_owner = port_owner(port);
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPort nport;
    WFDPipeline npipe;
    WFDint (*fn)(WFDDevice, WFDPort, WFDPipeline) = NULL;

    if (!valid_device(device) || owner < 0 || p_owner != owner) {
        bad_handle();
        return 0;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPipelineLayerOrder");
    set_backend(owner);
    return fn ? fn(ndev, nport, npipe) : 0;
}

WFDint wfdGetPipelineTransparency(WFDDevice device, WFDPipeline pipeline, WFDbitfield *trans,
                                  WFDint transCount)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    WFDint (*fn)(WFDDevice, WFDPipeline, WFDbitfield *, WFDint) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return 0;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdGetPipelineTransparency");
    set_backend(owner);
    return fn ? fn(ndev, npipe, trans, transCount) : 0;
}

void wfdSetPipelineTSColor(WFDDevice device, WFDPipeline pipeline, WFDTSColorFormat colorFormat,
                           WFDint count, const void *color)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    void (*fn)(WFDDevice, WFDPipeline, WFDTSColorFormat, WFDint, const void *) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdSetPipelineTSColor");
    set_backend(owner);
    if (fn) {
        fn(ndev, npipe, colorFormat, count, color);
    }
}

void wfdBindPipelineToPort(WFDDevice device, WFDPort port, WFDPipeline pipeline)
{
    int slot = -1;
    int p_owner = port_owner(port);
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPort nport;
    WFDPipeline npipe;
    void (*fn)(WFDDevice, WFDPort, WFDPipeline) = NULL;

    if (!valid_device(device) || owner < 0 || p_owner != owner) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdBindPipelineToPort");
    set_backend(owner);
    if (fn) {
        fn(ndev, nport, npipe);
    }
}

WFDSource wfdCreateSourceFromImage(WFDDevice device, WFDPipeline pipeline, WFDEGLImage image,
                                   const WFDint *attribList)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    void *shadow = NULL;
    WFDEGLImage call_img = image;
    WFDSource (*fn)(WFDDevice, WFDPipeline, WFDEGLImage, const WFDint *) = NULL;
    WFDSource nsrc;
    WFDSource pub = WFD_INVALID_HANDLE;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return WFD_INVALID_HANDLE;
    }

    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    shadow = build_primary_shadow_locked(owner, slot, image);
    if (shadow) {
        call_img = shadow;
    }
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdCreateSourceFromImage");
    set_backend(owner);
    nsrc = fn ? fn(ndev, npipe, call_img, attribList) : WFD_INVALID_HANDLE;

    pthread_mutex_lock(&g_lock);
    if (nsrc != WFD_INVALID_HANDLE) {
        pub = register_handle_locked(&g_source_table, owner, nsrc);
        if (pub == WFD_INVALID_HANDLE) {
            void (*destroy_src)(WFDDevice, WFDSource) = NULL;
            void *sym = sdk_symbol_raw_locked(owner, "wfdDestroySource");
            memcpy(&destroy_src, &sym, sizeof(destroy_src));
            free(shadow);
            pthread_mutex_unlock(&g_lock);
            if (destroy_src) {
                destroy_src(ndev, nsrc);
            }
            g_local_error = WFD_ERROR_OUT_OF_MEMORY;
            return WFD_INVALID_HANDLE;
        }
        if (shadow) {
            track_shadow_locked(owner, nsrc, shadow);
        }
    } else {
        free(shadow);
    }
    pthread_mutex_unlock(&g_lock);

    if (image) {
        proxy_log("[wfd-proxy-v42] wfdCreateSourceFromImage owner=%d slot=%d w=%d h=%d fmt=%d usage=0x%x flags=0x%x shadow=%d ret=0x%x\n",
                  owner, slot,
                  img_read_i32(image, 0x00), img_read_i32(image, 0x04),
                  img_read_i32(image, 0x08), img_read_u32(image, 0x0c),
                  img_read_u32(image, 0x10), shadow != NULL ? 1 : 0, pub);
    }
    return pub;
}

WFDSource wfdCreateSourceFromStream(WFDDevice device, WFDPipeline pipeline,
                                    WFDNativeStreamType stream, const WFDint *attribList)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    WFDSource (*fn)(WFDDevice, WFDPipeline, WFDNativeStreamType, const WFDint *) = NULL;
    WFDSource nsrc;
    WFDSource pub = WFD_INVALID_HANDLE;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return WFD_INVALID_HANDLE;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdCreateSourceFromStream");
    set_backend(owner);
    nsrc = fn ? fn(ndev, npipe, stream, attribList) : WFD_INVALID_HANDLE;
    if (nsrc != WFD_INVALID_HANDLE) {
        pthread_mutex_lock(&g_lock);
        pub = register_handle_locked(&g_source_table, owner, nsrc);
        pthread_mutex_unlock(&g_lock);
        if (pub == WFD_INVALID_HANDLE) {
            void (*destroy_src)(WFDDevice, WFDSource) = NULL;
            FETCH_SDK_FN(owner, destroy_src, "wfdDestroySource");
            if (destroy_src) {
                destroy_src(ndev, nsrc);
            }
            g_local_error = WFD_ERROR_OUT_OF_MEMORY;
            return WFD_INVALID_HANDLE;
        }
    }
    return pub;
}

void wfdDestroySource(WFDDevice device, WFDSource source)
{
    int owner;
    WFDSource nsrc = WFD_INVALID_HANDLE;
    WFDDevice ndev;
    void (*fn)(WFDDevice, WFDSource) = NULL;

    if (!valid_device(device)) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    owner = resolve_handle_locked(&g_source_table, source, &nsrc);
    if (owner < 0) {
        pthread_mutex_unlock(&g_lock);
        bad_handle();
        return;
    }
    ndev = g_native_device[owner];
    forget_handle_locked(&g_source_table, source);
    release_shadow_for_source_locked(owner, nsrc);
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdDestroySource");
    set_backend(owner);
    if (fn) {
        fn(ndev, nsrc);
    }
}

void wfdBindSourceToPipeline(WFDDevice device, WFDPipeline pipeline, WFDSource source,
                             WFDTransition transition, const WFDRect *region)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDSource nsrc = WFD_INVALID_HANDLE;
    int src_owner = owner;
    WFDDevice ndev;
    WFDPipeline npipe;
    void (*fn)(WFDDevice, WFDPipeline, WFDSource, WFDTransition, const WFDRect *) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    if (source != WFD_INVALID_HANDLE) {
        src_owner = resolve_handle_locked(&g_source_table, source, &nsrc);
        if (src_owner != owner) {
            pthread_mutex_unlock(&g_lock);
            bad_handle();
            return;
        }
    }
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdBindSourceToPipeline");
    set_backend(owner);
    if (fn) {
        fn(ndev, npipe, nsrc, transition, region);
    }
}

WFDMask wfdCreateMaskFromImage(WFDDevice device, WFDPipeline pipeline, WFDEGLImage image,
                               const WFDint *attribList)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    WFDMask (*fn)(WFDDevice, WFDPipeline, WFDEGLImage, const WFDint *) = NULL;
    WFDMask nmask;
    WFDMask pub = WFD_INVALID_HANDLE;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return WFD_INVALID_HANDLE;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdCreateMaskFromImage");
    set_backend(owner);
    nmask = fn ? fn(ndev, npipe, image, attribList) : WFD_INVALID_HANDLE;
    if (nmask != WFD_INVALID_HANDLE) {
        pthread_mutex_lock(&g_lock);
        pub = register_handle_locked(&g_mask_table, owner, nmask);
        pthread_mutex_unlock(&g_lock);
        if (pub == WFD_INVALID_HANDLE) {
            void (*destroy_mask)(WFDDevice, WFDMask) = NULL;
            FETCH_SDK_FN(owner, destroy_mask, "wfdDestroyMask");
            if (destroy_mask) {
                destroy_mask(ndev, nmask);
            }
            g_local_error = WFD_ERROR_OUT_OF_MEMORY;
            return WFD_INVALID_HANDLE;
        }
    }
    return pub;
}

WFDMask wfdCreateMaskFromStream(WFDDevice device, WFDPipeline pipeline,
                                WFDNativeStreamType stream, const WFDint *attribList)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDDevice ndev;
    WFDPipeline npipe;
    WFDMask (*fn)(WFDDevice, WFDPipeline, WFDNativeStreamType, const WFDint *) = NULL;
    WFDMask nmask;
    WFDMask pub = WFD_INVALID_HANDLE;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return WFD_INVALID_HANDLE;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdCreateMaskFromStream");
    set_backend(owner);
    nmask = fn ? fn(ndev, npipe, stream, attribList) : WFD_INVALID_HANDLE;
    if (nmask != WFD_INVALID_HANDLE) {
        pthread_mutex_lock(&g_lock);
        pub = register_handle_locked(&g_mask_table, owner, nmask);
        pthread_mutex_unlock(&g_lock);
        if (pub == WFD_INVALID_HANDLE) {
            void (*destroy_mask)(WFDDevice, WFDMask) = NULL;
            FETCH_SDK_FN(owner, destroy_mask, "wfdDestroyMask");
            if (destroy_mask) {
                destroy_mask(ndev, nmask);
            }
            g_local_error = WFD_ERROR_OUT_OF_MEMORY;
            return WFD_INVALID_HANDLE;
        }
    }
    return pub;
}

void wfdDestroyMask(WFDDevice device, WFDMask mask)
{
    int owner;
    WFDMask nmask = WFD_INVALID_HANDLE;
    WFDDevice ndev;
    void (*fn)(WFDDevice, WFDMask) = NULL;

    if (!valid_device(device)) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    owner = resolve_handle_locked(&g_mask_table, mask, &nmask);
    if (owner < 0) {
        pthread_mutex_unlock(&g_lock);
        bad_handle();
        return;
    }
    ndev = g_native_device[owner];
    forget_handle_locked(&g_mask_table, mask);
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdDestroyMask");
    set_backend(owner);
    if (fn) {
        fn(ndev, nmask);
    }
}

void wfdBindMaskToPipeline(WFDDevice device, WFDPipeline pipeline, WFDMask mask,
                           WFDTransition transition)
{
    int slot = -1;
    int owner = pipe_owner(pipeline, &slot);
    WFDMask nmask = WFD_INVALID_HANDLE;
    int mask_owner = owner;
    WFDDevice ndev;
    WFDPipeline npipe;
    void (*fn)(WFDDevice, WFDPipeline, WFDMask, WFDTransition) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return;
    }
    pthread_mutex_lock(&g_lock);
    if (mask != WFD_INVALID_HANDLE) {
        mask_owner = resolve_handle_locked(&g_mask_table, mask, &nmask);
        if (mask_owner != owner) {
            pthread_mutex_unlock(&g_lock);
            bad_handle();
            return;
        }
    }
    ndev = g_native_device[owner];
    npipe = g_native_pipe[owner][slot];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdBindMaskToPipeline");
    set_backend(owner);
    if (fn) {
        fn(ndev, npipe, nmask, transition);
    }
}

WFDErrorCode wfdCreateWFDEGLImagesQNX(WFDDevice device, WFDint width, WFDint height,
                                      WFDint format, WFDint usage, WFDint count,
                                      WFDEGLImage *images)
{
    int owner = g_last_backend;
    int matched = -1;
    int o;
    WFDDevice ndev;
    WFDErrorCode (*create_fn)(WFDDevice, WFDint, WFDint, WFDint, WFDint, WFDint, WFDEGLImage *) = NULL;
    WFDErrorCode (*destroy_fn)(WFDDevice, WFDint, WFDEGLImage *) = NULL;
    WFDErrorCode err;
    int split;

    if (!valid_device(device)) {
        bad_handle();
        return WFD_ERROR_BAD_DEVICE;
    }
    if (count < 0 || count > MAX_SPLIT_IMAGES || (count > 0 && !images)) {
        return WFD_ERROR_ILLEGAL_ARGUMENT;
    }

    pthread_mutex_lock(&g_lock);
    if (width > 0 && height > 0) {
        for (o = 0; o < BACKEND_COUNT; o++) {
            if (g_fb_width[o] > 0 && g_fb_height[o] > 0 &&
                ((g_fb_width[o] == width && g_fb_height[o] == height) ||
                 (g_fb_width[o] == height && g_fb_height[o] == width))) {
                if (matched < 0) {
                    matched = o;
                } else {
                    matched = -1;
                    break;
                }
            }
        }
    }
    if (matched >= 0) {
        owner = matched;
    }
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, create_fn, "wfdCreateWFDEGLImagesQNX");
    FETCH_SDK_FN(owner, destroy_fn, "wfdDestroyWFDEGLImagesQNX");
    set_backend(owner);
    if (!create_fn) {
        return WFD_ERROR_NOT_SUPPORTED;
    }

    split = (((uint32_t)usage & 1u) != 0 &&
             (format == 6 || format == 8 || format == 9) &&
             count > 1);

    if (split) {
        WFDint i;
        if (!destroy_fn) {
            return WFD_ERROR_NOT_SUPPORTED;
        }
        for (i = 0; i < count; i++) {
            images[i] = NULL;
        }
        for (i = 0; i < count; i++) {
            err = create_fn(ndev, width, height, format, usage, 1, &images[i]);
            proxy_log("[wfd-proxy-v42] createImages split owner=%d idx=%d err=0x%x ptr=%d\n",
                      owner, i, err, images[i] != NULL ? 1 : 0);
            if (err != WFD_ERROR_NONE || !images[i]) {
                if (err == WFD_ERROR_NONE) {
                    err = WFD_ERROR_OUT_OF_MEMORY;
                }
                rollback_allocated_images(destroy_fn, ndev, i + 1, images);
                return err;
            }
        }
        err = WFD_ERROR_NONE;
    } else {
        err = create_fn(ndev, width, height, format, usage, count, images);
        if (err != WFD_ERROR_NONE) {
            return err;
        }
    }

    if (count > 0 && images) {
        int ok;
        pthread_mutex_lock(&g_lock);
        ok = remember_images_locked(owner, count, images, width, height, format, (uint32_t)usage);
        pthread_mutex_unlock(&g_lock);
        if (!ok) {
            rollback_allocated_images(destroy_fn, ndev, count, images);
            return WFD_ERROR_OUT_OF_MEMORY;
        }
    }

    proxy_log("[wfd-proxy-v42] wfdCreateWFDEGLImagesQNX owner=%d w=%d h=%d fmt=%d usage=0x%x count=%d split=%d ok\n",
              owner, width, height, format, usage, count, split);
    return WFD_ERROR_NONE;
}

WFDErrorCode wfdDestroyWFDEGLImagesQNX(WFDDevice device, WFDint count, WFDEGLImage *images)
{
    int owner;
    WFDDevice ndev;
    WFDErrorCode (*fn)(WFDDevice, WFDint, WFDEGLImage *) = NULL;
    WFDErrorCode err;

    if (!valid_device(device)) {
        bad_handle();
        return WFD_ERROR_BAD_DEVICE;
    }
    if (!images || count < 0) {
        return WFD_ERROR_ILLEGAL_ARGUMENT;
    }
    if (count == 0) {
        return WFD_ERROR_NONE;
    }

    pthread_mutex_lock(&g_lock);
    owner = owner_of_images_locked(count, images);
    if (owner < 0) {
        pthread_mutex_unlock(&g_lock);
        bad_handle();
        return WFD_ERROR_BAD_HANDLE;
    }
    ndev = g_native_device[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdDestroyWFDEGLImagesQNX");
    set_backend(owner);
    err = fn ? fn(ndev, count, images) : WFD_ERROR_NOT_SUPPORTED;
    if (err == WFD_ERROR_NONE) {
        pthread_mutex_lock(&g_lock);
        forget_images_locked(count, images);
        pthread_mutex_unlock(&g_lock);
    }
    proxy_log("[wfd-proxy-v42] wfdDestroyWFDEGLImagesQNX owner=%d count=%d err=0x%x\n",
              owner, count, err);
    return err;
}

WFDErrorCode wfdWaitForVSyncQNX(WFDDevice device, WFDPort port)
{
    int owner = port_owner(port);
    WFDDevice ndev;
    WFDPort nport;
    WFDErrorCode (*fn)(WFDDevice, WFDPort) = NULL;

    if (!valid_device(device) || owner < 0) {
        bad_handle();
        return WFD_ERROR_BAD_HANDLE;
    }
    pthread_mutex_lock(&g_lock);
    ndev = g_native_device[owner];
    nport = g_native_port[owner];
    pthread_mutex_unlock(&g_lock);

    FETCH_SDK_FN(owner, fn, "wfdWaitForVSyncQNX");
    set_backend(owner);
    return fn ? fn(ndev, nport) : WFD_ERROR_NOT_SUPPORTED;
}

void wfdDeviceCommit(WFDDevice device, WFDCommitType type, WFDHandle handle)
{
    void (*fn)(WFDDevice, WFDCommitType, WFDHandle) = NULL;

    if (!valid_device(device)) {
        bad_device();
        return;
    }
    if (type == WFD_COMMIT_ENTIRE_DEVICE) {
        int o;
        for (o = 0; o < BACKEND_COUNT; o++) {
            WFDDevice ndev;
            pthread_mutex_lock(&g_lock);
            ndev = g_native_device[o];
            pthread_mutex_unlock(&g_lock);
            FETCH_SDK_FN(o, fn, "wfdDeviceCommit");
            set_backend(o);
            if (fn) {
                fn(ndev, WFD_COMMIT_ENTIRE_DEVICE, ndev);
            }
        }
        return;
    }
    if (type == WFD_COMMIT_ENTIRE_PORT) {
        int owner = port_owner((WFDPort)handle);
        if (owner < 0) {
            bad_handle();
            return;
        }
        {
            WFDDevice ndev;
            WFDPort nport;
            pthread_mutex_lock(&g_lock);
            ndev = g_native_device[owner];
            nport = g_native_port[owner];
            pthread_mutex_unlock(&g_lock);
            FETCH_SDK_FN(owner, fn, "wfdDeviceCommit");
            set_backend(owner);
            if (fn) {
                fn(ndev, WFD_COMMIT_ENTIRE_PORT, nport);
            }
        }
        return;
    }
    if (type == WFD_COMMIT_PIPELINE) {
        int slot = -1;
        int owner = pipe_owner((WFDPipeline)handle, &slot);
        if (owner < 0) {
            bad_handle();
            return;
        }
        {
            WFDDevice ndev;
            WFDPipeline npipe;
            pthread_mutex_lock(&g_lock);
            ndev = g_native_device[owner];
            npipe = g_native_pipe[owner][slot];
            pthread_mutex_unlock(&g_lock);
            FETCH_SDK_FN(owner, fn, "wfdDeviceCommit");
            set_backend(owner);
            if (fn) {
                fn(ndev, WFD_COMMIT_PIPELINE, npipe);
            }
        }
        return;
    }
    g_local_error = WFD_ERROR_ILLEGAL_ARGUMENT;
}
