/* Emulator-only, experimental two-port QNX7 Screen WFD proxy.
 *
 * Original SDK VMware WFD remains loaded by Screen. This preload opens a
 * separately named copy with the proven single-port ID2 remap and routes
 * public CID/meter handles to separate SDK state. No firmware file is changed.
 * Screen compatibility and independent pixels must be verified in a guest.
 */
#define _QNX_SOURCE 1
#include <WF/wfd.h>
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

enum { CID = 0, METER = 1, N_BACKENDS = 2, N_PIPES = 3,
       MAX_SOURCES = 128 };
enum { PUB_METER_PORT = 0x47525002, PUB_METER_MODE = 0x47524d02,
       PUB_METER_PIPE_BASE = 0x47526020, PUB_METER_SOURCE_BASE = 0x47527000 };
#if defined(GR86_CID_PIPE1_CONTROL)
/* Opt-in A/B only: exact proven CID config with one public RGB pipeline 1.
 * Keep meter IDs distinct while still enumerating its second port/pipelines. */
static const WFDint public_pipe_ids[N_BACKENDS][N_PIPES] = {
    { 1, 2, 3 }, { 21, 22, 23 }
};
#else
static const WFDint public_pipe_ids[N_BACKENDS][N_PIPES] = {
    { 11, 12, 13 }, { 2, 3, 4 }
};
#endif
static const WFDint native_pipe_ids[N_PIPES] = { 1, 2, 3 };

typedef struct {
    WFDSource public_handle;
    WFDSource native_handle;
    int owner;
} source_route;
typedef struct {
    WFDSource native_handle;
    void *record;
    int owner;
} shadow_route;
typedef struct {
    WFDEGLImage image;
    int owner;
} image_route;

static void *meter_lib;
static WFDDevice native_device[N_BACKENDS];
static WFDPort native_port[N_BACKENDS];
static WFDPortMode native_mode[N_BACKENDS];
static WFDPipeline native_pipe[N_BACKENDS][N_PIPES];
static source_route sources[MAX_SOURCES];
static unsigned source_count;
static shadow_route shadows[MAX_SOURCES];
static unsigned shadow_count;
static image_route image_routes[MAX_SOURCES];
static unsigned image_route_count;
static uint32_t meter_source_serial;
static __thread int last_backend;
static __thread WFDErrorCode local_error;
static pthread_mutex_t routes_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned log_count;
static uint64_t image_identity[N_BACKENDS][8];
static unsigned image_count[N_BACKENDS];
static WFDint framebuffer_width[N_BACKENDS];
static WFDint framebuffer_height[N_BACKENDS];

static void proxy_log(const char *format, ...) {
    const char *path = getenv("GR86_DUAL_WFD_LOG");
    char line[256];
    int fd, length, saved = errno;
    va_list args;
    if (!path || !*path || __sync_fetch_and_add(&log_count, 1) >= 512)
        return;
    va_start(args, format);
    length = vsnprintf(line, sizeof(line), format, args);
    va_end(args);
    if (length <= 0 || (size_t)length >= sizeof(line)) {
        errno = saved;
        return;
    }
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd >= 0) {
        (void)write(fd, line, (size_t)length);
        (void)close(fd);
    }
    errno = saved;
}

static void image_metadata(const char *stage, int owner, int ordinal,
                           WFDEGLImage image) {
    uint32_t fields[4], flags, bytes;
    uint64_t identity;
    int match = -1;
    unsigned i;
    if (!image) {
        proxy_log("GR86_DUAL_WFD image_meta stage=%s ordinal=%d null=1\n",
                  stage, ordinal);
        return;
    }
    /* SDK allocates a 0x68-byte record and validates these exact offsets. */
    memcpy(fields, image, sizeof(fields));
    memcpy(&flags, (const char *)image + 0x10, sizeof(flags));
    memcpy(&bytes, (const char *)image + 0x20, sizeof(bytes));
    memcpy(&identity, (const char *)image + 0x28, sizeof(identity));
    if (owner >= CID && owner < N_BACKENDS)
        for (i = 0; i < image_count[owner]; ++i)
            if (identity == image_identity[owner][i]) {
                match = (int)i; break;
            }
    proxy_log("GR86_DUAL_WFD image_meta stage=%s owner=%d ordinal=%d width=%u height=%u format=%u usage=0x%x flags=0x%x bytes=%u first_identity_match=%d alloc_identity_match=%d\n",
              stage, owner, ordinal, fields[0], fields[1], fields[2], fields[3],
              flags, bytes, owner >= CID && owner < N_BACKENDS &&
              image_count[owner] && identity == image_identity[owner][0], match);
}

/* The SDK retains the image pointer in each source. Keep a private, exact
 * 0x68-byte copy until that native source is destroyed. The only changed
 * field is the SDK's +0x28 framebuffer identity check; +0x48, the surface ID
 * consumed by its present path, and all backing metadata stay untouched. */
static void *source_shadow(WFDEGLImage image, int owner) {
    uint64_t identity, required;
    void *record;
    if (!image || owner < CID || owner >= N_BACKENDS ||
        !image_count[owner]) return NULL;
    memcpy(&identity, (const char *)image + 0x28, sizeof(identity));
    required = image_identity[owner][0];
    if (identity == required) return NULL;
    record = malloc(0x68);
    if (!record) return NULL;
    memcpy(record, image, 0x68);
    memcpy((char *)record + 0x28, &required, sizeof(required));
    return record;
}

static int remember_images(int owner, WFDint count, WFDEGLImage *images) {
    WFDint i;
    if (count < 0 || !images) return 0;
    for (i = 0; i < count; ++i) if (!images[i]) return 0;
    pthread_mutex_lock(&routes_lock);
    if ((unsigned)count > MAX_SOURCES - image_route_count) {
        pthread_mutex_unlock(&routes_lock);
        return 0;
    }
    for (i = 0; i < count; ++i)
        image_routes[image_route_count++] =
            (image_route){ images[i], owner };
    pthread_mutex_unlock(&routes_lock);
    return 1;
}

static int owner_of_images(WFDint count, WFDEGLImage *images) {
    WFDint i;
    unsigned j;
    int owner = -1;
    if (count <= 0 || !images) return -1;
    pthread_mutex_lock(&routes_lock);
    for (i = 0; i < count; ++i) {
        int found = -1;
        for (j = 0; j < image_route_count; ++j)
            if (image_routes[j].image == images[i]) {
                found = image_routes[j].owner;
                break;
            }
        if (found < 0 || (owner >= 0 && found != owner)) {
            owner = -1;
            break;
        }
        owner = found;
    }
    pthread_mutex_unlock(&routes_lock);
    return owner;
}

static void forget_images(WFDint count, WFDEGLImage *images) {
    WFDint i;
    unsigned j;
    pthread_mutex_lock(&routes_lock);
    for (i = 0; i < count; ++i)
        for (j = 0; j < image_route_count; ++j)
            if (image_routes[j].image == images[i]) {
                image_routes[j] = image_routes[--image_route_count];
                break;
            }
    pthread_mutex_unlock(&routes_lock);
}

static void *sdk_symbol(int owner, const char *name) {
    return dlsym(owner == METER ? meter_lib : RTLD_NEXT, name);
}
static int valid_device(WFDDevice dev) {
    return dev && dev == native_device[CID] && native_device[METER];
}
static int port_owner(WFDPort port) {
    if (native_port[CID] && port == native_port[CID]) return CID;
    if (port == PUB_METER_PORT && native_port[METER]) return METER;
    return -1;
}
static int mode_owner(WFDPortMode mode) {
    if (native_mode[CID] && mode == native_mode[CID]) return CID;
    if (mode == PUB_METER_MODE && native_mode[METER]) return METER;
    return -1;
}
static int pipe_owner(WFDPipeline pipeline, int *slot) {
    int i;
    for (i = 0; i < N_PIPES; ++i) {
        if (native_pipe[CID][i] && pipeline == native_pipe[CID][i]) {
            *slot = i; return CID;
        }
        if (native_pipe[METER][i] &&
            pipeline == (WFDPipeline)(PUB_METER_PIPE_BASE + i)) {
            *slot = i; return METER;
        }
    }
    return -1;
}
static int public_pipe_index(WFDint id, int *slot) {
    int owner, i;
    for (owner = 0; owner < N_BACKENDS; ++owner)
        for (i = 0; i < N_PIPES; ++i)
            if (id == public_pipe_ids[owner][i]) {
                *slot = i; return owner;
            }
    return -1;
}
static WFDSource native_source(WFDSource source, int owner) {
    unsigned i;
    if (!source) return 0;
    if (owner == CID) return source;
    pthread_mutex_lock(&routes_lock);
    for (i = 0; i < source_count; ++i) {
        if (sources[i].owner == owner && sources[i].public_handle == source) {
            WFDSource result = sources[i].native_handle;
            pthread_mutex_unlock(&routes_lock);
            return result;
        }
    }
    pthread_mutex_unlock(&routes_lock);
    local_error = WFD_ERROR_BAD_HANDLE;
    return 0;
}
static WFDSource public_meter_source(WFDSource native) {
    WFDSource public_handle;
    if (!native) return 0;
    pthread_mutex_lock(&routes_lock);
    if (source_count == MAX_SOURCES) {
        pthread_mutex_unlock(&routes_lock);
        {
            typedef void (*destroy_fn)(WFDDevice, WFDSource);
            destroy_fn destroy = (destroy_fn)sdk_symbol(METER,
                                                        "wfdDestroySource");
            if (destroy) destroy(native_device[METER], native);
        }
        local_error = WFD_ERROR_OUT_OF_MEMORY;
        return 0;
    }
    public_handle = (WFDSource)(PUB_METER_SOURCE_BASE +
                     ++meter_source_serial);
    sources[source_count++] = (source_route){ public_handle, native, METER };
    pthread_mutex_unlock(&routes_lock);
    return public_handle;
}
static void set_backend(int owner) { last_backend = owner; }
static void bad_handle(void) { local_error = WFD_ERROR_BAD_HANDLE; }

WFDint wfdEnumerateDevices(WFDint *ids, WFDint count, const WFDint *filter) {
    typedef WFDint (*fn)(WFDint *, WFDint, const WFDint *);
    fn call = (fn)sdk_symbol(CID, "wfdEnumerateDevices");
    return call ? call(ids, count, filter) : 0;
}

WFDDevice wfdCreateDevice(WFDint id, const WFDint *attrs) {
    typedef WFDDevice (*fn)(WFDint, const WFDint *);
    typedef WFDint (*enum_fn)(WFDDevice, WFDint *, WFDint,
                              const WFDint *);
    fn cid_call = (fn)sdk_symbol(CID, "wfdCreateDevice");
    fn meter_call;
    enum_fn meter_ports;
    WFDint meter_id = -1;
    if (!cid_call || native_device[CID]) return 0;
    native_device[CID] = cid_call(id, attrs);
    if (!native_device[CID]) return 0;
    proxy_log("GR86_DUAL_WFD original_device_ok=1\n");
    meter_lib = dlopen("/dev/shmem/loaderfat/vmware/libHwWFDvmware-meter.so",
                       RTLD_NOW | RTLD_LOCAL);
    if (!meter_lib) goto fail;
    meter_call = (fn)sdk_symbol(METER, "wfdCreateDevice");
    meter_ports = (enum_fn)sdk_symbol(METER, "wfdEnumeratePorts");
    if (!meter_call || !meter_ports || meter_call == cid_call) goto fail;
    native_device[METER] = meter_call(id, attrs);
    if (!native_device[METER]) goto fail;
    if (meter_ports(native_device[METER], &meter_id, 1, NULL) != 1 ||
        meter_id != 2) goto fail;
    set_backend(CID);
    proxy_log("GR86_DUAL_WFD meter_device_ok=1 port_id=%d\n", meter_id);
    return native_device[CID];
fail:
    proxy_log("GR86_DUAL_WFD meter_device_setup_failed=1\n");
    if (native_device[METER]) {
        typedef WFDErrorCode (*destroy_fn)(WFDDevice);
        destroy_fn destroy = (destroy_fn)sdk_symbol(METER,
                                                    "wfdDestroyDevice");
        if (destroy) (void)destroy(native_device[METER]);
        native_device[METER] = 0;
    }
    if (meter_lib) { dlclose(meter_lib); meter_lib = NULL; }
    if (native_device[CID]) {
        typedef WFDErrorCode (*destroy_fn)(WFDDevice);
        destroy_fn destroy = (destroy_fn)sdk_symbol(CID,
                                                    "wfdDestroyDevice");
        if (destroy) (void)destroy(native_device[CID]);
        native_device[CID] = 0;
    }
    local_error = WFD_ERROR_NOT_SUPPORTED;
    return 0;
}

WFDErrorCode wfdDestroyDevice(WFDDevice dev) {
    typedef WFDErrorCode (*fn)(WFDDevice);
    WFDErrorCode result = WFD_ERROR_NONE;
    int owner;
    if (!valid_device(dev)) { bad_handle(); return WFD_ERROR_BAD_DEVICE; }
    for (owner = METER; owner >= CID; --owner) {
        fn call = (fn)sdk_symbol(owner, "wfdDestroyDevice");
        if (call) {
            WFDErrorCode next = call(native_device[owner]);
            if (next != WFD_ERROR_NONE) result = next;
        }
        native_device[owner] = 0;
    }
    if (meter_lib) dlclose(meter_lib);
    meter_lib = NULL;
    memset(native_port, 0, sizeof(native_port));
    memset(native_mode, 0, sizeof(native_mode));
    memset(native_pipe, 0, sizeof(native_pipe));
    pthread_mutex_lock(&routes_lock);
    while (shadow_count) free(shadows[--shadow_count].record);
    memset(shadows, 0, sizeof(shadows));
    memset(image_count, 0, sizeof(image_count));
    memset(image_identity, 0, sizeof(image_identity));
    memset(framebuffer_width, 0, sizeof(framebuffer_width));
    memset(framebuffer_height, 0, sizeof(framebuffer_height));
    image_route_count = 0;
    memset(image_routes, 0, sizeof(image_routes));
    source_count = 0;
    memset(sources, 0, sizeof(sources));
    pthread_mutex_unlock(&routes_lock);
    return result;
}

WFDErrorCode wfdGetError(WFDDevice dev) {
    typedef WFDErrorCode (*fn)(WFDDevice);
    WFDErrorCode result;
    fn call;
    if (local_error != WFD_ERROR_NONE) {
        result = local_error;
        local_error = WFD_ERROR_NONE;
        proxy_log("GR86_DUAL_WFD get_error local=1 result=0x%x\n", result);
        return result;
    }
    if (!valid_device(dev)) {
        proxy_log("GR86_DUAL_WFD get_error invalid_device=1\n");
        return WFD_ERROR_BAD_DEVICE;
    }
    call = (fn)sdk_symbol(last_backend, "wfdGetError");
    result = call ? call(native_device[last_backend]) : WFD_ERROR_NOT_SUPPORTED;
    proxy_log("GR86_DUAL_WFD get_error owner=%d result=0x%x\n",
              last_backend, result);
    return result;
}

WFDboolean wfdIsExtensionSupported(WFDDevice dev, const char *extension) {
    typedef WFDboolean (*fn)(WFDDevice, const char *);
    fn call;
    if (!valid_device(dev)) { bad_handle(); return WFD_FALSE; }
    call = (fn)sdk_symbol(CID, "wfdIsExtensionSupported");
    set_backend(CID);
    return call ? call(native_device[CID], extension) : WFD_FALSE;
}

WFDint wfdGetStrings(WFDDevice dev, WFDStringID name,
                      const char **strings, WFDint count) {
    typedef WFDint (*fn)(WFDDevice, WFDStringID, const char **, WFDint);
    fn call;
    if (!valid_device(dev)) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(CID, "wfdGetStrings");
    set_backend(CID);
    return call ? call(native_device[CID], name, strings, count) : 0;
}

WFDint wfdGetDeviceAttribi(WFDDevice dev, WFDDeviceAttrib attr) {
    typedef WFDint (*fn)(WFDDevice, WFDDeviceAttrib);
    fn call;
    if (!valid_device(dev)) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(CID, "wfdGetDeviceAttribi");
    set_backend(CID);
    return call ? call(native_device[CID], attr) : 0;
}

void wfdSetDeviceAttribi(WFDDevice dev, WFDDeviceAttrib attr, WFDint value) {
    typedef void (*fn)(WFDDevice, WFDDeviceAttrib, WFDint);
    int owner;
    if (!valid_device(dev)) { bad_handle(); return; }
    for (owner = CID; owner <= METER; ++owner) {
        fn call = (fn)sdk_symbol(owner, "wfdSetDeviceAttribi");
        if (call) call(native_device[owner], attr, value);
    }
    set_backend(METER);
}

WFDEvent wfdCreateEvent(WFDDevice dev, const WFDint *attrs) {
    typedef WFDEvent (*fn)(WFDDevice, const WFDint *);
    fn call;
    if (!valid_device(dev)) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(CID, "wfdCreateEvent");
    set_backend(CID);
    return call ? call(native_device[CID], attrs) : 0;
}

void wfdDestroyEvent(WFDDevice dev, WFDEvent event) {
    typedef void (*fn)(WFDDevice, WFDEvent);
    fn call;
    if (!valid_device(dev)) { bad_handle(); return; }
    call = (fn)sdk_symbol(CID, "wfdDestroyEvent");
    set_backend(CID);
    if (call) call(native_device[CID], event);
}

WFDint wfdGetEventAttribi(WFDDevice dev, WFDEvent event,
                           WFDEventAttrib attr) {
    typedef WFDint (*fn)(WFDDevice, WFDEvent, WFDEventAttrib);
    fn call;
    if (!valid_device(dev)) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(CID, "wfdGetEventAttribi");
    set_backend(CID);
    return call ? call(native_device[CID], event, attr) : 0;
}

WFDEventType wfdDeviceEventWait(WFDDevice dev, WFDEvent event,
                                 WFDtime timeout) {
    typedef WFDEventType (*fn)(WFDDevice, WFDEvent, WFDtime);
    fn call;
    if (!valid_device(dev)) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(CID, "wfdDeviceEventWait");
    set_backend(CID);
    return call ? call(native_device[CID], event, timeout) : 0;
}

void wfdDeviceEventAsync(WFDDevice dev, WFDEvent event,
                          WFDEGLDisplay display, WFDEGLSync sync) {
    typedef void (*fn)(WFDDevice, WFDEvent, WFDEGLDisplay, WFDEGLSync);
    fn call;
    if (!valid_device(dev)) { bad_handle(); return; }
    call = (fn)sdk_symbol(CID, "wfdDeviceEventAsync");
    set_backend(CID);
    if (call) call(native_device[CID], event, display, sync);
}

void wfdDeviceEventFilter(WFDDevice dev, WFDEvent event,
                           const WFDEventType *filter) {
    typedef void (*fn)(WFDDevice, WFDEvent, const WFDEventType *);
    fn call;
    if (!valid_device(dev)) { bad_handle(); return; }
    call = (fn)sdk_symbol(CID, "wfdDeviceEventFilter");
    set_backend(CID);
    if (call) call(native_device[CID], event, filter);
}

WFDint wfdEnumeratePorts(WFDDevice dev, WFDint *ids, WFDint count,
                         const WFDint *filter) {
    if (!valid_device(dev) || count < 0 || (count && !ids) || filter) {
        bad_handle(); return 0;
    }
#if defined(GR86_CID_ONLY_EXPOSED) && !defined(GR86_PORT_ONLY_EXPOSED)
    /* A/B only: retain the meter backend but hide its public port. */
    if (count > 0) ids[0] = 1;
    proxy_log("GR86_DUAL_WFD enumerate_ports count=%d result=1 cid_mask=1\n",
              count);
    return 1;
#else
    if (count > 0) ids[0] = 1;
    if (count > 1) ids[1] = 2;
    proxy_log("GR86_DUAL_WFD enumerate_ports count=%d result=2\n", count);
    return 2;
#endif
}

WFDPort wfdCreatePort(WFDDevice dev, WFDint id, const WFDint *attrs) {
    typedef WFDPort (*fn)(WFDDevice, WFDint, const WFDint *);
    int owner = id == 1 ? CID : id == 2 ? METER : -1;
    fn call;
    proxy_log("GR86_DUAL_WFD create_port_enter id=%d owner=%d\n", id,
              owner);
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(owner, "wfdCreatePort");
    if (!call) return 0;
    set_backend(owner);
    native_port[owner] = call(native_device[owner], id, attrs);
    if (!native_port[owner]) {
        proxy_log("GR86_DUAL_WFD create_port_fail id=%d owner=%d\n",
                  id, owner);
        return 0;
    }
    proxy_log("GR86_DUAL_WFD create_port id=%d owner=%d ok=1\n", id, owner);
    return owner == CID ? native_port[CID] : PUB_METER_PORT;
}

void wfdDestroyPort(WFDDevice dev, WFDPort port) {
    typedef void (*fn)(WFDDevice, WFDPort);
    int owner = port_owner(port);
    fn call;
    if (!valid_device(dev) || owner < 0) { bad_handle(); return; }
    call = (fn)sdk_symbol(owner, "wfdDestroyPort");
    set_backend(owner);
    if (call) call(native_device[owner], native_port[owner]);
    native_port[owner] = 0;
    native_mode[owner] = 0;
}

WFDint wfdGetPortModes(WFDDevice dev, WFDPort port, WFDPortMode *modes,
                       WFDint count) {
    typedef WFDint (*fn)(WFDDevice, WFDPort, WFDPortMode *, WFDint);
    int owner = port_owner(port);
    fn call;
    WFDint result;
    proxy_log("GR86_DUAL_WFD port_modes_enter owner=%d count=%d\n",
              owner, count);
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(owner, "wfdGetPortModes");
    if (!call) return 0;
    set_backend(owner);
    result = call(native_device[owner], native_port[owner], modes, count);
    if (result > 0 && modes && count > 0) {
        native_mode[owner] = modes[0];
        if (owner == METER) modes[0] = PUB_METER_MODE;
    }
    proxy_log("GR86_DUAL_WFD port_modes owner=%d result=%d\n",
              owner, result);
    return result;
}

WFDint wfdGetPortModeAttribi(WFDDevice dev, WFDPort port,
                              WFDPortMode mode, WFDPortModeAttrib attr) {
    typedef WFDint (*fn)(WFDDevice, WFDPort, WFDPortMode,
                          WFDPortModeAttrib);
    int owner = port_owner(port);
    fn call;
    proxy_log("GR86_DUAL_WFD mode_attribi_enter owner=%d attr=0x%x\n",
              owner, attr);
    if (!valid_device(dev) || owner < 0 || mode_owner(mode) != owner) {
        bad_handle(); return 0;
    }
    call = (fn)sdk_symbol(owner, "wfdGetPortModeAttribi");
    set_backend(owner);
    {
        WFDint result = call ? call(native_device[owner], native_port[owner],
                                    native_mode[owner], attr) : 0;
        proxy_log("GR86_DUAL_WFD mode_attribi_exit owner=%d attr=0x%x value=%d\n",
                  owner, attr, result);
        return result;
    }
}

WFDfloat wfdGetPortModeAttribf(WFDDevice dev, WFDPort port,
                                WFDPortMode mode, WFDPortModeAttrib attr) {
    typedef WFDfloat (*fn)(WFDDevice, WFDPort, WFDPortMode,
                            WFDPortModeAttrib);
    int owner = port_owner(port);
    fn call;
    if (!valid_device(dev) || owner < 0 || mode_owner(mode) != owner) {
        bad_handle(); return 0;
    }
    call = (fn)sdk_symbol(owner, "wfdGetPortModeAttribf");
    set_backend(owner);
    return call ? call(native_device[owner], native_port[owner],
                       native_mode[owner], attr) : 0;
}

void wfdSetPortMode(WFDDevice dev, WFDPort port, WFDPortMode mode) {
    typedef void (*fn)(WFDDevice, WFDPort, WFDPortMode);
    int owner = port_owner(port);
    fn call;
    if (!valid_device(dev) || owner < 0 || mode_owner(mode) != owner) {
        bad_handle(); return;
    }
    call = (fn)sdk_symbol(owner, "wfdSetPortMode");
    set_backend(owner);
    if (call) call(native_device[owner], native_port[owner],
                   native_mode[owner]);
}

WFDPortMode wfdGetCurrentPortMode(WFDDevice dev, WFDPort port) {
    typedef WFDPortMode (*fn)(WFDDevice, WFDPort);
    int owner = port_owner(port);
    WFDPortMode result;
    fn call;
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(owner, "wfdGetCurrentPortMode");
    if (!call) return 0;
    set_backend(owner);
    result = call(native_device[owner], native_port[owner]);
    return owner == METER && result == native_mode[METER] ?
           PUB_METER_MODE : result;
}

WFDint wfdGetPortAttribi(WFDDevice dev, WFDPort port,
                          WFDPortConfigAttrib attr) {
    typedef WFDint (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib);
    int owner = port_owner(port);
    fn call;
    WFDint result;
    proxy_log("GR86_DUAL_WFD port_attribi_enter owner=%d attr=0x%x\n",
              owner, attr);
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(owner, "wfdGetPortAttribi");
    if (!call) return 0;
    set_backend(owner);
    result = call(native_device[owner], native_port[owner], attr);
    proxy_log("GR86_DUAL_WFD port_attribi_exit owner=%d attr=0x%x value=%d\n",
              owner, attr, result);
    if (owner == METER && attr == WFD_PORT_ID) return 2;
    return result;
}

void wfdGetPortAttribiv(WFDDevice dev, WFDPort port,
                         WFDPortConfigAttrib attr, WFDint count,
                         WFDint *value) {
    typedef void (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib,
                       WFDint, WFDint *);
    int owner = port_owner(port), i;
    fn call;
    proxy_log("GR86_DUAL_WFD port_attribiv_enter owner=%d attr=0x%x count=%d\n",
              owner, attr, count);
    if (!valid_device(dev) || owner < 0) { bad_handle(); return; }
    call = (fn)sdk_symbol(owner, "wfdGetPortAttribiv");
    if (!call) return;
    set_backend(owner);
    call(native_device[owner], native_port[owner], attr, count, value);
    proxy_log("GR86_DUAL_WFD port_attribiv_exit owner=%d attr=0x%x\n",
              owner, attr);
    if (attr == WFD_PORT_BINDABLE_PIPELINE_IDS && value && count > 0) {
        for (i = 0; i < count && i < N_PIPES; ++i) {
            if (value[i] != native_pipe_ids[i]) {
                local_error = WFD_ERROR_INCONSISTENCY;
                return;
            }
            value[i] = public_pipe_ids[owner][i];
        }
    }
}

#define PORT_F_GET(name, type) \
type name(WFDDevice dev, WFDPort port, WFDPortConfigAttrib attr) { \
    typedef type (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib); \
    int owner = port_owner(port); \
    fn call; \
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; } \
    call = (fn)sdk_symbol(owner, #name); set_backend(owner); \
    return call ? call(native_device[owner], native_port[owner], attr) : 0; \
}
PORT_F_GET(wfdGetPortAttribf, WFDfloat)
#undef PORT_F_GET

#define PORT_VEC_GET(name, type) \
void name(WFDDevice dev, WFDPort port, WFDPortConfigAttrib attr, \
          WFDint count, type *value) { \
    typedef void (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib, \
                       WFDint, type *); \
    int owner = port_owner(port); \
    fn call; \
    if (!valid_device(dev) || owner < 0) { bad_handle(); return; } \
    call = (fn)sdk_symbol(owner, #name); set_backend(owner); \
    if (call) call(native_device[owner], native_port[owner], \
                   attr, count, value); \
}
PORT_VEC_GET(wfdGetPortAttribfv, WFDfloat)
#undef PORT_VEC_GET

#define PORT_SET(name, type) \
void name(WFDDevice dev, WFDPort port, WFDPortConfigAttrib attr, type value) { \
    typedef void (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib, type); \
    int owner = port_owner(port); \
    fn call; \
    if (!valid_device(dev) || owner < 0) { bad_handle(); return; } \
    call = (fn)sdk_symbol(owner, #name); set_backend(owner); \
    if (call) call(native_device[owner], native_port[owner], attr, value); \
}
PORT_SET(wfdSetPortAttribi, WFDint)
PORT_SET(wfdSetPortAttribf, WFDfloat)
#undef PORT_SET

#define PORT_VEC_SET(name, type) \
void name(WFDDevice dev, WFDPort port, WFDPortConfigAttrib attr, \
          WFDint count, const type *value) { \
    typedef void (*fn)(WFDDevice, WFDPort, WFDPortConfigAttrib, \
                       WFDint, const type *); \
    int owner = port_owner(port); \
    fn call; \
    if (!valid_device(dev) || owner < 0) { bad_handle(); return; } \
    call = (fn)sdk_symbol(owner, #name); set_backend(owner); \
    if (call) call(native_device[owner], native_port[owner], \
                   attr, count, value); \
}
PORT_VEC_SET(wfdSetPortAttribiv, WFDint)
PORT_VEC_SET(wfdSetPortAttribfv, WFDfloat)
#undef PORT_VEC_SET

WFDint wfdGetDisplayDataFormats(WFDDevice dev, WFDPort port,
                                 WFDDisplayDataFormat *formats, WFDint count) {
    typedef WFDint (*fn)(WFDDevice, WFDPort, WFDDisplayDataFormat *, WFDint);
    int owner = port_owner(port);
    fn call;
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(owner, "wfdGetDisplayDataFormats");
    set_backend(owner);
    return call ? call(native_device[owner], native_port[owner],
                       formats, count) : 0;
}

WFDint wfdGetDisplayData(WFDDevice dev, WFDPort port,
                          WFDDisplayDataFormat format, WFDuint8 *data,
                          WFDint count) {
    typedef WFDint (*fn)(WFDDevice, WFDPort, WFDDisplayDataFormat,
                          WFDuint8 *, WFDint);
    int owner = port_owner(port);
    fn call;
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(owner, "wfdGetDisplayData");
    set_backend(owner);
    return call ? call(native_device[owner], native_port[owner],
                       format, data, count) : 0;
}

WFDint wfdEnumeratePipelines(WFDDevice dev, WFDint *ids, WFDint count,
                             const WFDint *filter) {
    int owner, slot, at = 0;
    if (!valid_device(dev) || count < 0 || (count && !ids) || filter) {
        bad_handle(); return 0;
    }
    for (owner = 0; owner < N_BACKENDS; ++owner) {
#if defined(GR86_CID_ONLY_EXPOSED)
        if (owner == METER) break;
#endif
        for (slot = 0; slot < N_PIPES; ++slot)
            if (at++ < count) ids[at - 1] = public_pipe_ids[owner][slot];
    }
#if defined(GR86_CID_ONLY_EXPOSED)
    proxy_log("GR86_DUAL_WFD enumerate_pipelines count=%d result=3 cid_mask=1\n",
              count);
    return N_PIPES;
#else
    proxy_log("GR86_DUAL_WFD enumerate_pipelines count=%d result=6\n",
              count);
    return N_BACKENDS * N_PIPES;
#endif
}

WFDPipeline wfdCreatePipeline(WFDDevice dev, WFDint id,
                               const WFDint *attrs) {
    typedef WFDPipeline (*fn)(WFDDevice, WFDint, const WFDint *);
    int slot, owner = public_pipe_index(id, &slot);
    fn call;
    proxy_log("GR86_DUAL_WFD create_pipeline_enter id=%d owner=%d slot=%d\n",
              id, owner, owner < 0 ? -1 : slot);
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(owner, "wfdCreatePipeline");
    if (!call) {
        proxy_log("GR86_DUAL_WFD create_pipeline_missing_symbol id=%d\n", id);
        return 0;
    }
    set_backend(owner);
    native_pipe[owner][slot] = call(native_device[owner],
                                    native_pipe_ids[slot], attrs);
    if (!native_pipe[owner][slot]) {
        proxy_log("GR86_DUAL_WFD create_pipeline_fail id=%d owner=%d native_id=%d\n",
                  id, owner, native_pipe_ids[slot]);
        return 0;
    }
    proxy_log("GR86_DUAL_WFD create_pipeline id=%d owner=%d ok=1\n",
              id, owner);
    return owner == CID ? native_pipe[CID][slot] :
                          (WFDPipeline)(PUB_METER_PIPE_BASE + slot);
}

void wfdDestroyPipeline(WFDDevice dev, WFDPipeline pipeline) {
    typedef void (*fn)(WFDDevice, WFDPipeline);
    int slot, owner = pipe_owner(pipeline, &slot);
    fn call;
    if (!valid_device(dev) || owner < 0) { bad_handle(); return; }
    call = (fn)sdk_symbol(owner, "wfdDestroyPipeline");
    set_backend(owner);
    if (call) call(native_device[owner], native_pipe[owner][slot]);
    native_pipe[owner][slot] = 0;
}

WFDint wfdGetPipelineAttribi(WFDDevice dev, WFDPipeline pipeline,
                              WFDPipelineConfigAttrib attr) {
    typedef WFDint (*fn)(WFDDevice, WFDPipeline,
                          WFDPipelineConfigAttrib);
    int slot, owner = pipe_owner(pipeline, &slot);
    WFDint result;
    fn call;
    proxy_log("GR86_DUAL_WFD pipe_attribi_enter owner=%d slot=%d attr=0x%x\n",
              owner, owner < 0 ? -1 : slot, attr);
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(owner, "wfdGetPipelineAttribi");
    if (!call) return 0;
    set_backend(owner);
    result = call(native_device[owner], native_pipe[owner][slot], attr);
    proxy_log("GR86_DUAL_WFD pipe_attribi_exit owner=%d slot=%d attr=0x%x value=%d\n",
              owner, slot, attr, result);
    return attr == WFD_PIPELINE_ID ? public_pipe_ids[owner][slot] : result;
}

#define PIPE_FLOAT_GET(name) \
WFDfloat name(WFDDevice dev, WFDPipeline pipeline, \
              WFDPipelineConfigAttrib attr) { \
    typedef WFDfloat (*fn)(WFDDevice, WFDPipeline, \
                            WFDPipelineConfigAttrib); \
    int slot, owner = pipe_owner(pipeline, &slot); \
    fn call; \
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; } \
    call = (fn)sdk_symbol(owner, #name); set_backend(owner); \
    return call ? call(native_device[owner], native_pipe[owner][slot], attr) : 0; \
}
PIPE_FLOAT_GET(wfdGetPipelineAttribf)
#undef PIPE_FLOAT_GET

#define PIPE_VEC_GET(name, type) \
void name(WFDDevice dev, WFDPipeline pipeline, \
          WFDPipelineConfigAttrib attr, WFDint count, type *value) { \
    typedef void (*fn)(WFDDevice, WFDPipeline, \
                       WFDPipelineConfigAttrib, WFDint, type *); \
    int slot, owner = pipe_owner(pipeline, &slot); \
    fn call; \
    proxy_log("GR86_DUAL_WFD " #name "_enter owner=%d slot=%d attr=0x%x count=%d\n", \
              owner, owner < 0 ? -1 : slot, attr, count); \
    if (!valid_device(dev) || owner < 0) { bad_handle(); return; } \
    call = (fn)sdk_symbol(owner, #name); set_backend(owner); \
    if (call) call(native_device[owner], native_pipe[owner][slot], \
                   attr, count, value); \
    proxy_log("GR86_DUAL_WFD " #name "_exit owner=%d slot=%d\n", owner, slot); \
}
PIPE_VEC_GET(wfdGetPipelineAttribiv, WFDint)
PIPE_VEC_GET(wfdGetPipelineAttribfv, WFDfloat)
#undef PIPE_VEC_GET

#define PIPE_SET(name, type) \
void name(WFDDevice dev, WFDPipeline pipeline, \
          WFDPipelineConfigAttrib attr, type value) { \
    typedef void (*fn)(WFDDevice, WFDPipeline, \
                       WFDPipelineConfigAttrib, type); \
    int slot, owner = pipe_owner(pipeline, &slot); \
    fn call; \
    if (!valid_device(dev) || owner < 0) { bad_handle(); return; } \
    call = (fn)sdk_symbol(owner, #name); set_backend(owner); \
    if (call) call(native_device[owner], native_pipe[owner][slot], \
                   attr, value); \
}
PIPE_SET(wfdSetPipelineAttribi, WFDint)
PIPE_SET(wfdSetPipelineAttribf, WFDfloat)
#undef PIPE_SET

#define PIPE_VEC_SET(name, type) \
void name(WFDDevice dev, WFDPipeline pipeline, \
          WFDPipelineConfigAttrib attr, WFDint count, const type *value) { \
    typedef void (*fn)(WFDDevice, WFDPipeline, \
                       WFDPipelineConfigAttrib, WFDint, const type *); \
    int slot, owner = pipe_owner(pipeline, &slot); \
    fn call; \
    if (!valid_device(dev) || owner < 0) { bad_handle(); return; } \
    call = (fn)sdk_symbol(owner, #name); set_backend(owner); \
    if (call) call(native_device[owner], native_pipe[owner][slot], \
                   attr, count, value); \
}
PIPE_VEC_SET(wfdSetPipelineAttribiv, WFDint)
PIPE_VEC_SET(wfdSetPipelineAttribfv, WFDfloat)
#undef PIPE_VEC_SET

WFDint wfdGetPipelineLayerOrder(WFDDevice dev, WFDPort port,
                                 WFDPipeline pipeline) {
    typedef WFDint (*fn)(WFDDevice, WFDPort, WFDPipeline);
    int slot, owner = pipe_owner(pipeline, &slot);
    fn call;
    proxy_log("GR86_DUAL_WFD layer_order_enter owner=%d slot=%d port_owner=%d\n",
              owner, owner < 0 ? -1 : slot, port_owner(port));
    if (!valid_device(dev) || owner < 0 || port_owner(port) != owner) {
        bad_handle(); return 0;
    }
    call = (fn)sdk_symbol(owner, "wfdGetPipelineLayerOrder");
    set_backend(owner);
    {
        WFDint result = call ? call(native_device[owner], native_port[owner],
                                    native_pipe[owner][slot]) : 0;
        proxy_log("GR86_DUAL_WFD layer_order_exit owner=%d slot=%d value=%d\n",
                  owner, slot, result);
        return result;
    }
}

WFDint wfdGetPipelineTransparency(WFDDevice dev, WFDPipeline pipeline,
                                   WFDbitfield *values, WFDint count) {
    typedef WFDint (*fn)(WFDDevice, WFDPipeline, WFDbitfield *, WFDint);
    int slot, owner = pipe_owner(pipeline, &slot);
    fn call;
    proxy_log("GR86_DUAL_WFD transparency_enter owner=%d slot=%d count=%d\n",
              owner, owner < 0 ? -1 : slot, count);
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(owner, "wfdGetPipelineTransparency");
    set_backend(owner);
    {
        WFDint result = call ? call(native_device[owner],
                                    native_pipe[owner][slot], values, count) : 0;
        proxy_log("GR86_DUAL_WFD transparency_exit owner=%d slot=%d result=%d\n",
                  owner, slot, result);
        return result;
    }
}

void wfdSetPipelineTSColor(WFDDevice dev, WFDPipeline pipeline,
                            WFDTSColorFormat format, WFDint count,
                            const void *color) {
    typedef void (*fn)(WFDDevice, WFDPipeline, WFDTSColorFormat,
                       WFDint, const void *);
    int slot, owner = pipe_owner(pipeline, &slot);
    fn call;
    proxy_log("GR86_DUAL_WFD ts_color_enter owner=%d slot=%d format=0x%x count=%d\n",
              owner, owner < 0 ? -1 : slot, format, count);
    if (!valid_device(dev) || owner < 0) { bad_handle(); return; }
    call = (fn)sdk_symbol(owner, "wfdSetPipelineTSColor");
    set_backend(owner);
    if (call) call(native_device[owner], native_pipe[owner][slot],
                   format, count, color);
    proxy_log("GR86_DUAL_WFD ts_color_exit owner=%d slot=%d\n", owner, slot);
}

WFDSource wfdCreateSourceFromImage(WFDDevice dev, WFDPipeline pipeline,
                                   WFDEGLImage image, const WFDint *attrs) {
    typedef WFDSource (*fn)(WFDDevice, WFDPipeline, WFDEGLImage,
                             const WFDint *);
    int slot, owner = pipe_owner(pipeline, &slot);
    WFDSource native;
    WFDSource result;
    void *shadow = NULL;
    uint64_t identity = 0;
    int needs_shadow = 0;
    fn call;
    proxy_log("GR86_DUAL_WFD create_source_enter owner=%d slot=%d\n",
              owner, owner < 0 ? -1 : slot);
    image_metadata("source", owner, -1, image);
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(owner, "wfdCreateSourceFromImage");
    if (!call) return 0;
    if (image && image_count[owner] && slot == 0) {
        memcpy(&identity, (const char *)image + 0x28, sizeof(identity));
        needs_shadow = identity != image_identity[owner][0];
        if (needs_shadow) {
            shadow = source_shadow(image, owner);
            if (!shadow) {
                local_error = WFD_ERROR_OUT_OF_MEMORY;
                return 0;
            }
        }
    }
    set_backend(owner);
    native = call(native_device[owner], native_pipe[owner][slot],
                  shadow ? (WFDEGLImage)shadow : image, attrs);
    proxy_log("GR86_DUAL_WFD create_source owner=%d shadow=%d result_nonzero=%d\n",
              owner, shadow != NULL, native != 0);
    if (!native) { free(shadow); return 0; }
    result = owner == CID ? native : public_meter_source(native);
    if (!result) { free(shadow); return 0; }
    if (shadow) {
        pthread_mutex_lock(&routes_lock);
        if (shadow_count == MAX_SOURCES) {
            pthread_mutex_unlock(&routes_lock);
            wfdDestroySource(dev, result);
            free(shadow);
            local_error = WFD_ERROR_OUT_OF_MEMORY;
            return 0;
        }
        shadows[shadow_count++] = (shadow_route){ native, shadow, owner };
        pthread_mutex_unlock(&routes_lock);
    }
    return result;
}

void wfdDestroySource(WFDDevice dev, WFDSource source) {
    typedef void (*fn)(WFDDevice, WFDSource);
    unsigned i;
    WFDSource native = source;
    void *shadow = NULL;
    int owner = CID;
    fn call;
    if (!valid_device(dev) || !source) { bad_handle(); return; }
    pthread_mutex_lock(&routes_lock);
    for (i = 0; i < source_count; ++i) {
        if (sources[i].public_handle == source &&
            sources[i].owner == METER) {
            native = sources[i].native_handle;
            owner = METER;
            sources[i] = sources[--source_count];
            break;
        }
    }
    pthread_mutex_unlock(&routes_lock);
    call = (fn)sdk_symbol(owner, "wfdDestroySource");
    set_backend(owner);
    if (call) call(native_device[owner], native);
    pthread_mutex_lock(&routes_lock);
    for (i = 0; i < shadow_count; ++i) {
        if (shadows[i].owner == owner &&
            shadows[i].native_handle == native) {
            shadow = shadows[i].record;
            shadows[i] = shadows[--shadow_count];
            break;
        }
    }
    pthread_mutex_unlock(&routes_lock);
    free(shadow);
}

WFDSource wfdCreateSourceFromStream(WFDDevice dev, WFDPipeline pipeline,
                                    WFDNativeStreamType stream,
                                    const WFDint *attrs) {
    typedef WFDSource (*fn)(WFDDevice, WFDPipeline,
                             WFDNativeStreamType, const WFDint *);
    int slot, owner = pipe_owner(pipeline, &slot);
    fn call;
    if (!valid_device(dev) || owner < 0) { bad_handle(); return 0; }
    call = (fn)sdk_symbol(owner, "wfdCreateSourceFromStream");
    set_backend(owner);
    if (!call) return 0;
    {
        WFDSource native = call(native_device[owner], native_pipe[owner][slot],
                                stream, attrs);
        return owner == CID ? native : public_meter_source(native);
    }
}

/* QNX7 SDK VMware extension, measured seven-argument SysV ABI. Screen
 * finishes the owning port/pipeline setup immediately before requesting that
 * display's framebuffer images. Use that thread's active backend, then keep
 * ownership with each returned image for destruction. SDK mode geometry
 * getters return zero on both ports, so they cannot identify the owner. */
WFDErrorCode wfdCreateWFDEGLImagesQNX(WFDDevice dev, WFDint width,
    WFDint height, WFDint format, WFDint usage, WFDint count,
    WFDEGLImage *images) {
    typedef WFDErrorCode (*fn)(WFDDevice, WFDint, WFDint, WFDint,
                                WFDint, WFDint, WFDEGLImage *);
    fn call;
    WFDErrorCode result;
    int owner = last_backend;
    int match = -1;
    int rotated = 0;
    int candidate;
    for (candidate = CID; candidate < N_BACKENDS; ++candidate)
        if (width > 0 && height > 0 &&
            ((framebuffer_width[candidate] == width &&
              framebuffer_height[candidate] == height) ||
             (framebuffer_width[candidate] == height &&
              framebuffer_height[candidate] == width))) {
            if (match >= 0) { match = -1; break; }
            match = candidate;
            rotated = framebuffer_width[candidate] == height &&
                      framebuffer_height[candidate] == width;
        }
    if (match >= 0) owner = match;
    proxy_log("GR86_DUAL_WFD create_images_enter owner=%d geometry_match=%d rotated=%d width=%d height=%d format=%d usage=0x%x count=%d\n",
              owner, match >= 0, match >= 0 && rotated,
              width, height, format, usage, count);
    if (!valid_device(dev)) { bad_handle(); return WFD_ERROR_BAD_DEVICE; }
    if (owner < CID || owner >= N_BACKENDS || count < 0 ||
        count > MAX_SOURCES) return WFD_ERROR_ILLEGAL_ARGUMENT;
    call = (fn)sdk_symbol(owner, "wfdCreateWFDEGLImagesQNX");
    set_backend(owner);
    /* The SDK's format-6/8/9 framebuffer paths with usage bit 1 accept only
     * one image per call. Screen requests three for each display. Keep each
     * WFDEGLImage SDK-owned and return the ordinary array ABI to Screen. */
    if (call && (usage & 1) && (format == 6 || format == 8 || format == 9) &&
        count > 1 && images) {
        typedef WFDErrorCode (*destroy_fn)(WFDDevice, WFDint, WFDEGLImage *);
        destroy_fn destroy = (destroy_fn)sdk_symbol(owner,
                                                  "wfdDestroyWFDEGLImagesQNX");
        WFDint i, j;
        if (!destroy) {
            proxy_log("GR86_DUAL_WFD create_images_split_no_destroy\n");
            return WFD_ERROR_NOT_SUPPORTED;
        }
        image_count[owner] = 0;
        memset(image_identity[owner], 0, sizeof(image_identity[owner]));
        for (i = 0; i < count; ++i) images[i] = NULL;
        for (i = 0; i < count; ++i) {
            result = call(native_device[owner], width, height, format, usage,
                          1, &images[i]);
            proxy_log("GR86_DUAL_WFD create_images_one owner=%d index=%d result=0x%x nonnull=%d\n",
                      owner, i, result, images[i] != NULL);
            if (result == WFD_ERROR_NONE && images[i]) {
                uint64_t identity;
                memcpy(&identity, (const char *)images[i] + 0x28,
                       sizeof(identity));
                if (image_count[owner] < sizeof(image_identity[owner]) /
                                          sizeof(image_identity[owner][0]))
                    image_identity[owner][image_count[owner]++] = identity;
                image_metadata("allocated", owner, i, images[i]);
            }
            if (result != WFD_ERROR_NONE || !images[i]) {
                WFDint rollback_count = i + (images[i] != NULL);
                if (result == WFD_ERROR_NONE)
                    result = WFD_ERROR_INCONSISTENCY;
                if (rollback_count > 0) {
                    WFDErrorCode rollback = destroy(native_device[owner],
                                                      rollback_count, images);
                    proxy_log("GR86_DUAL_WFD create_images_rollback count=%d result=0x%x\n",
                              rollback_count, rollback);
                }
                for (j = 0; j < count; ++j) images[j] = NULL;
                proxy_log("GR86_DUAL_WFD create_images_exit result=0x%x\n",
                          result);
                return result;
            }
        }
        if (!remember_images(owner, count, images)) {
            result = destroy(native_device[owner], count, images);
            proxy_log("GR86_DUAL_WFD create_images_track_failed owner=%d rollback=0x%x\n",
                      owner, result);
            for (j = 0; j < count; ++j) images[j] = NULL;
            return WFD_ERROR_OUT_OF_MEMORY;
        }
        if (usage & 1) {
            framebuffer_width[owner] = width;
            framebuffer_height[owner] = height;
        }
        proxy_log("GR86_DUAL_WFD create_images_exit owner=%d result=0x0 split=%d\n",
                  owner, count);
        return WFD_ERROR_NONE;
    }
    result = call ? call(native_device[owner], width, height, format, usage,
                         count, images) : WFD_ERROR_NOT_SUPPORTED;
    if (result == WFD_ERROR_NONE && count > 0 && images && images[0] &&
        !remember_images(owner, count, images)) {
        typedef WFDErrorCode (*destroy_fn)(WFDDevice, WFDint, WFDEGLImage *);
        destroy_fn destroy = (destroy_fn)sdk_symbol(owner,
                                                  "wfdDestroyWFDEGLImagesQNX");
        if (destroy) (void)destroy(native_device[owner], count, images);
        result = WFD_ERROR_OUT_OF_MEMORY;
    }
    proxy_log("GR86_DUAL_WFD create_images_exit owner=%d result=0x%x\n",
              owner, result);
    return result;
}

WFDErrorCode wfdDestroyWFDEGLImagesQNX(WFDDevice dev, WFDint count,
                                        WFDEGLImage *images) {
    typedef WFDErrorCode (*fn)(WFDDevice, WFDint, WFDEGLImage *);
    fn call;
    WFDErrorCode result;
    int owner;
    if (!valid_device(dev)) { bad_handle(); return WFD_ERROR_BAD_DEVICE; }
    owner = owner_of_images(count, images);
    if (owner < 0) { bad_handle(); return WFD_ERROR_BAD_HANDLE; }
    call = (fn)sdk_symbol(owner, "wfdDestroyWFDEGLImagesQNX");
    set_backend(owner);
    result = call ? call(native_device[owner], count, images) :
                    WFD_ERROR_NOT_SUPPORTED;
    if (result == WFD_ERROR_NONE) forget_images(count, images);
    proxy_log("GR86_DUAL_WFD destroy_images owner=%d count=%d result=0x%x\n",
              owner, count, result);
    return result;
}

WFDErrorCode wfdWaitForVSyncQNX(WFDDevice dev, WFDPort port) {
    typedef WFDErrorCode (*fn)(WFDDevice, WFDPort);
    int owner = port_owner(port);
    fn call;
    if (!valid_device(dev) || owner < 0) {
        bad_handle(); return WFD_ERROR_BAD_HANDLE;
    }
    call = (fn)sdk_symbol(owner, "wfdWaitForVSyncQNX");
    set_backend(owner);
    return call ? call(native_device[owner], native_port[owner]) :
                  WFD_ERROR_NOT_SUPPORTED;
}

void wfdBindPipelineToPort(WFDDevice dev, WFDPort port,
                           WFDPipeline pipeline) {
    typedef void (*fn)(WFDDevice, WFDPort, WFDPipeline);
    int slot, owner = port_owner(port);
    fn call;
    if (!valid_device(dev) || owner < 0 ||
        pipe_owner(pipeline, &slot) != owner) { bad_handle(); return; }
    call = (fn)sdk_symbol(owner, "wfdBindPipelineToPort");
    if (!call) return;
    set_backend(owner);
    call(native_device[owner], native_port[owner], native_pipe[owner][slot]);
    proxy_log("GR86_DUAL_WFD bind_pipeline owner=%d slot=%d\n",
              owner, slot);
}

void wfdBindSourceToPipeline(WFDDevice dev, WFDPipeline pipeline,
                             WFDSource source, WFDTransition transition,
                             const WFDRect *region) {
    typedef void (*fn)(WFDDevice, WFDPipeline, WFDSource, WFDTransition,
                       const WFDRect *);
    int slot, owner = pipe_owner(pipeline, &slot);
    WFDSource native;
    fn call;
    if (!valid_device(dev) || owner < 0) { bad_handle(); return; }
    native = native_source(source, owner);
    if (source && !native) return;
    if (owner == CID && source >= PUB_METER_SOURCE_BASE &&
        source < PUB_METER_SOURCE_BASE + meter_source_serial + 1) {
        bad_handle(); return;
    }
    call = (fn)sdk_symbol(owner, "wfdBindSourceToPipeline");
    if (!call) return;
    set_backend(owner);
    call(native_device[owner], native_pipe[owner][slot], native,
         transition, region);
    proxy_log("GR86_DUAL_WFD bind_source owner=%d slot=%d nonzero=%d\n",
              owner, slot, native != 0);
}

void wfdDeviceCommit(WFDDevice dev, WFDCommitType type, WFDHandle handle) {
    typedef void (*fn)(WFDDevice, WFDCommitType, WFDHandle);
    int slot, owner;
    WFDHandle native;
    fn call;
    if (!valid_device(dev)) { bad_handle(); return; }
    if (type == WFD_COMMIT_ENTIRE_DEVICE) {
        for (owner = CID; owner <= METER; ++owner) {
            call = (fn)sdk_symbol(owner, "wfdDeviceCommit");
            if (call) call(native_device[owner], type, 0);
        }
        return;
    }
    if (type == WFD_COMMIT_ENTIRE_PORT) {
        owner = port_owner((WFDPort)handle);
        native = owner < 0 ? 0 : native_port[owner];
    } else if (type == WFD_COMMIT_PIPELINE) {
        owner = pipe_owner((WFDPipeline)handle, &slot);
        native = owner < 0 ? 0 : native_pipe[owner][slot];
    } else { owner = -1; native = 0; }
    if (owner < 0) { bad_handle(); return; }
    call = (fn)sdk_symbol(owner, "wfdDeviceCommit");
    if (!call) return;
    set_backend(owner);
    call(native_device[owner], type, native);
    proxy_log("GR86_DUAL_WFD commit owner=%d type=0x%x\n", owner, type);
}
