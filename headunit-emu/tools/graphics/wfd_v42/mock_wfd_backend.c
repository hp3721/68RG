/*
 * mock_wfd_backend.c
 *
 * Stateful offline mock of QNX VMware libHwWFDvmware.so ABI.
 * Compile twice with -DMOCK_PORT_ID=1 (CID) and -DMOCK_PORT_ID=2 (METER).
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef MOCK_PORT_ID
#define MOCK_PORT_ID 1
#endif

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
    SDK_IMAGE_SIZE = 0x68,
    WFD_ERROR_NONE = 0x0000,
    WFD_ERROR_OUT_OF_MEMORY = 0x7510,
    WFD_ERROR_ILLEGAL_ARGUMENT = 0x7511,
    WFD_ERROR_NOT_SUPPORTED = 0x7512,
    WFD_ERROR_BAD_HANDLE = 0x7517,
    WFD_PORT_ID = 0x7620,
    WFD_PORT_PIPELINE_ID_COUNT = 0x7632,
    WFD_PORT_BINDABLE_PIPELINE_IDS = 0x7633,
    WFD_PIPELINE_ID = 0x7720,
    WFD_PIPELINE_PORTID = 0x7721
};

typedef struct {
    int create_images_calls;
    int create_images_split_rejected;
    int create_images_last_count;
    int destroy_images_calls;
    int destroy_images_total_elements;
    int create_source_calls;
    int create_source_accepted;
    int create_source_rejected_usage;
    int create_source_rejected_identity;
    uint32_t last_source_flags;
    uint32_t last_source_usage;
    int destroy_source_calls;
    int bind_source_calls;
    int mask_calls;
    int vsync_calls;
    int commit_calls;
    int port_destroyed;
    int device_destroyed;
} mock_stats_t;

typedef struct {
    uint64_t magic;
    int fail_on_alloc_seq;
    int null_on_alloc_seq;
    int force_reg_mode_190;
    uint64_t svga_identity;
    int alloc_seq;
    int live_images;
    WFDErrorCode last_error;
    WFDDevice dev_handle;
    WFDPort port_handle;
    WFDPortMode mode_handle;
    WFDPipeline pipe_handles[3];
    WFDSource source_serial;
    mock_stats_t stats;
} mock_state_t;

static mock_state_t g_state = {
    .magic = 0x4d4f434b57464431ULL,
    .fail_on_alloc_seq = 0,
    .null_on_alloc_seq = 0,
    .force_reg_mode_190 = 0,
    .svga_identity = (MOCK_PORT_ID == 1) ? 0x11110000cafe0001ULL : 0x22220000cafe0002ULL,
    .alloc_seq = 0,
    .live_images = 0,
    .last_error = WFD_ERROR_NONE,
    .dev_handle = 100,
    .port_handle = 200,
    .mode_handle = 300,
    .pipe_handles = {401, 402, 403},
    .source_serial = 500
};

static uint64_t read_u64(const void *p, size_t off)
{
    uint64_t v = 0;
    memcpy(&v, (const uint8_t *)p + off, sizeof(v));
    return v;
}

static uint32_t read_u32(const void *p, size_t off)
{
    uint32_t v = 0;
    memcpy(&v, (const uint8_t *)p + off, sizeof(v));
    return v;
}

static int32_t read_i32(const void *p, size_t off)
{
    int32_t v = 0;
    memcpy(&v, (const uint8_t *)p + off, sizeof(v));
    return v;
}

static void write_i32(void *p, size_t off, int32_t v)
{
    memcpy((uint8_t *)p + off, &v, sizeof(v));
}

static void write_u32(void *p, size_t off, uint32_t v)
{
    memcpy((uint8_t *)p + off, &v, sizeof(v));
}

static void write_u64(void *p, size_t off, uint64_t v)
{
    memcpy((uint8_t *)p + off, &v, sizeof(v));
}

void mock_reset_control(int fail_seq, int null_seq, int reg190)
{
    g_state.fail_on_alloc_seq = fail_seq;
    g_state.null_on_alloc_seq = null_seq;
    g_state.force_reg_mode_190 = reg190;
    g_state.alloc_seq = 0;
    memset(&g_state.stats, 0, sizeof(g_state.stats));
    g_state.last_error = WFD_ERROR_NONE;
}

void mock_get_stats(mock_stats_t *out)
{
    if (out) {
        *out = g_state.stats;
    }
}

uint64_t mock_get_svga_identity(void)
{
    return g_state.svga_identity;
}

int mock_get_live_images(void)
{
    return g_state.live_images;
}

WFDint wfdEnumerateDevices(WFDint *deviceIds, WFDint deviceIdsCount, const WFDint *filterList)
{
    (void)filterList;
    if (deviceIds && deviceIdsCount > 0) {
        deviceIds[0] = 1;
    }
    return 1;
}

WFDDevice wfdCreateDevice(WFDint deviceId, const WFDint *attribList)
{
    (void)attribList;
    if (deviceId != 1) {
        return 0;
    }
    g_state.last_error = WFD_ERROR_NONE;
    return g_state.dev_handle;
}

WFDErrorCode wfdDestroyDevice(WFDDevice device)
{
    if (device != g_state.dev_handle) {
        return WFD_ERROR_BAD_HANDLE;
    }
    g_state.stats.device_destroyed++;
    return WFD_ERROR_NONE;
}

WFDErrorCode wfdGetError(WFDDevice device)
{
    WFDErrorCode e;
    (void)device;
    e = g_state.last_error;
    g_state.last_error = WFD_ERROR_NONE;
    return e;
}

WFDboolean wfdIsExtensionSupported(WFDDevice device, const char *string)
{
    (void)device;
    (void)string;
    return 1;
}

WFDint wfdGetStrings(WFDDevice device, WFDStringID name, const char **strings, WFDint stringsCount)
{
    (void)device;
    (void)name;
    if (strings && stringsCount > 0) {
        strings[0] = (MOCK_PORT_ID == 1) ? "mock-cid" : "mock-meter";
    }
    return 1;
}

WFDint wfdGetDeviceAttribi(WFDDevice device, WFDDeviceAttrib attrib)
{
    (void)device;
    (void)attrib;
    return 1;
}

void wfdSetDeviceAttribi(WFDDevice device, WFDDeviceAttrib attrib, WFDint value)
{
    (void)device;
    (void)attrib;
    (void)value;
}

WFDEvent wfdCreateEvent(WFDDevice device, const WFDint *attribList)
{
    (void)device;
    (void)attribList;
    return 77;
}

void wfdDestroyEvent(WFDDevice device, WFDEvent event)
{
    (void)device;
    (void)event;
}

WFDint wfdGetEventAttribi(WFDDevice device, WFDEvent event, WFDEventAttrib attrib)
{
    (void)device;
    (void)event;
    (void)attrib;
    return 0;
}

WFDEventType wfdDeviceEventWait(WFDDevice device, WFDEvent event, WFDtime timeout)
{
    (void)device;
    (void)event;
    (void)timeout;
    return 0;
}

void wfdDeviceEventAsync(WFDDevice device, WFDEvent event, WFDEGLDisplay display, WFDEGLSync sync)
{
    (void)device;
    (void)event;
    (void)display;
    (void)sync;
}

void wfdDeviceEventFilter(WFDDevice device, WFDEvent event, const WFDEventType *filter)
{
    (void)device;
    (void)event;
    (void)filter;
}

WFDint wfdEnumeratePorts(WFDDevice device, WFDint *portIds, WFDint portIdsCount, const WFDint *filterList)
{
    (void)filterList;
    if (device != g_state.dev_handle) {
        return 0;
    }
    if (portIds && portIdsCount > 0) {
        portIds[0] = MOCK_PORT_ID;
    }
    return 1;
}

WFDPort wfdCreatePort(WFDDevice device, WFDint portId, const WFDint *attribList)
{
    (void)attribList;
    if (device != g_state.dev_handle || portId != MOCK_PORT_ID) {
        g_state.last_error = WFD_ERROR_ILLEGAL_ARGUMENT;
        return 0;
    }
    return g_state.port_handle;
}

void wfdDestroyPort(WFDDevice device, WFDPort port)
{
    (void)device;
    (void)port;
    g_state.stats.port_destroyed++;
}

WFDint wfdGetPortModes(WFDDevice device, WFDPort port, WFDPortMode *modes, WFDint modesCount)
{
    if (device != g_state.dev_handle || port != g_state.port_handle) {
        return 0;
    }
    if (modes && modesCount > 0) {
        modes[0] = g_state.mode_handle;
    }
    return 1;
}

WFDint wfdGetPortModeAttribi(WFDDevice device, WFDPort port, WFDPortMode mode, WFDPortModeAttrib attrib)
{
    (void)device;
    (void)port;
    (void)mode;
    (void)attrib;
    return (MOCK_PORT_ID == 1) ? 1600 : 480;
}

WFDfloat wfdGetPortModeAttribf(WFDDevice device, WFDPort port, WFDPortMode mode, WFDPortModeAttrib attrib)
{
    (void)device;
    (void)port;
    (void)mode;
    (void)attrib;
    return 60.0f;
}

void wfdSetPortMode(WFDDevice device, WFDPort port, WFDPortMode mode)
{
    (void)device;
    (void)port;
    (void)mode;
}

WFDPortMode wfdGetCurrentPortMode(WFDDevice device, WFDPort port)
{
    if (device != g_state.dev_handle || port != g_state.port_handle) {
        return 0;
    }
    return g_state.mode_handle;
}

WFDint wfdGetPortAttribi(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib)
{
    (void)device;
    (void)port;
    if (attrib == WFD_PORT_ID) {
        /* Intentional bug simulation for non-remapped backend or native ID */
        return MOCK_PORT_ID;
    }
    if (attrib == WFD_PORT_PIPELINE_ID_COUNT) {
        return 3;
    }
    return 0;
}

void wfdGetPortAttribiv(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib,
                      WFDint count, WFDint *value)
{
    int i;
    (void)device;
    (void)port;
    if (!value || count <= 0) {
        return;
    }
    if (attrib == WFD_PORT_ID) {
        value[0] = MOCK_PORT_ID;
    } else if (attrib == WFD_PORT_BINDABLE_PIPELINE_IDS) {
        for (i = 0; i < count && i < 3; i++) {
            value[i] = i + 1;
        }
    }
}

WFDfloat wfdGetPortAttribf(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib)
{
    (void)device;
    (void)port;
    (void)attrib;
    return 0.0f;
}

void wfdGetPortAttribfv(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib,
                      WFDint count, WFDfloat *value)
{
    (void)device;
    (void)port;
    (void)attrib;
    if (value && count > 0) {
        memset(value, 0, (size_t)count * sizeof(WFDfloat));
    }
}

void wfdSetPortAttribi(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib, WFDint value)
{
    (void)device;
    (void)port;
    (void)attrib;
    (void)value;
}

void wfdSetPortAttribf(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib, WFDfloat value)
{
    (void)device;
    (void)port;
    (void)attrib;
    (void)value;
}

void wfdSetPortAttribiv(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib,
                      WFDint count, const WFDint *value)
{
    (void)device;
    (void)port;
    (void)attrib;
    (void)count;
    (void)value;
}

void wfdSetPortAttribfv(WFDDevice device, WFDPort port, WFDPortConfigAttrib attrib,
                      WFDint count, const WFDfloat *value)
{
    (void)device;
    (void)port;
    (void)attrib;
    (void)count;
    (void)value;
}

WFDint wfdGetDisplayDataFormats(WFDDevice device, WFDPort port, WFDDisplayDataFormat *format,
                                WFDint formatCount)
{
    (void)device;
    (void)port;
    (void)format;
    (void)formatCount;
    return 0;
}

WFDint wfdGetDisplayData(WFDDevice device, WFDPort port, WFDDisplayDataFormat format,
                         WFDuint8 *data, WFDint dataCount)
{
    (void)device;
    (void)port;
    (void)format;
    (void)data;
    (void)dataCount;
    return 0;
}

void wfdBindPipelineToPort(WFDDevice device, WFDPort port, WFDPipeline pipeline)
{
    (void)device;
    (void)port;
    (void)pipeline;
}

WFDint wfdEnumeratePipelines(WFDDevice device, WFDint *pipelineIds, WFDint pipelineIdsCount,
                             const WFDint *filterList)
{
    int i;
    (void)device;
    (void)filterList;
    if (pipelineIds) {
        for (i = 0; i < pipelineIdsCount && i < 3; i++) {
            pipelineIds[i] = i + 1;
        }
    }
    return 3;
}

WFDPipeline wfdCreatePipeline(WFDDevice device, WFDint pipelineId, const WFDint *attribList)
{
    (void)attribList;
    if (device != g_state.dev_handle || pipelineId < 1 || pipelineId > 3) {
        return 0;
    }
    return g_state.pipe_handles[pipelineId - 1];
}

void wfdDestroyPipeline(WFDDevice device, WFDPipeline pipeline)
{
    (void)device;
    (void)pipeline;
}

WFDint wfdGetPipelineAttribi(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib)
{
    int i;
    (void)device;
    for (i = 0; i < 3; i++) {
        if (g_state.pipe_handles[i] == pipeline) {
            if (attrib == WFD_PIPELINE_ID) {
                return i + 1;
            }
            if (attrib == WFD_PIPELINE_PORTID) {
                return MOCK_PORT_ID;
            }
        }
    }
    return 0;
}

void wfdGetPipelineAttribiv(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib,
                          WFDint count, WFDint *value)
{
    if (value && count > 0) {
        value[0] = wfdGetPipelineAttribi(device, pipeline, attrib);
    }
}

WFDfloat wfdGetPipelineAttribf(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib)
{
    (void)device;
    (void)pipeline;
    (void)attrib;
    return 0.0f;
}

void wfdGetPipelineAttribfv(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib,
                          WFDint count, WFDfloat *value)
{
    (void)device;
    (void)pipeline;
    (void)attrib;
    if (value && count > 0) {
        memset(value, 0, (size_t)count * sizeof(WFDfloat));
    }
}

void wfdSetPipelineAttribi(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib,
                          WFDint value)
{
    (void)device;
    (void)pipeline;
    (void)attrib;
    (void)value;
}

void wfdSetPipelineAttribf(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib,
                          WFDfloat value)
{
    (void)device;
    (void)pipeline;
    (void)attrib;
    (void)value;
}

void wfdSetPipelineAttribiv(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib,
                          WFDint count, const WFDint *value)
{
    (void)device;
    (void)pipeline;
    (void)attrib;
    (void)count;
    (void)value;
}

void wfdSetPipelineAttribfv(WFDDevice device, WFDPipeline pipeline, WFDPipelineConfigAttrib attrib,
                          WFDint count, const WFDfloat *value)
{
    (void)device;
    (void)pipeline;
    (void)attrib;
    (void)count;
    (void)value;
}

WFDint wfdGetPipelineTransparency(WFDDevice device, WFDPipeline pipeline, WFDbitfield *trans,
                                  WFDint transCount)
{
    (void)device;
    (void)pipeline;
    (void)trans;
    (void)transCount;
    return 0;
}

void wfdSetPipelineTSColor(WFDDevice device, WFDPipeline pipeline, WFDTSColorFormat colorFormat,
                           WFDint count, const void *color)
{
    (void)device;
    (void)pipeline;
    (void)colorFormat;
    (void)count;
    (void)color;
}

WFDint wfdGetPipelineLayerOrder(WFDDevice device, WFDPort port, WFDPipeline pipeline)
{
    (void)device;
    (void)port;
    (void)pipeline;
    return 1;
}

WFDErrorCode wfdCreateWFDEGLImagesQNX(WFDDevice device, WFDint width, WFDint height,
                                      WFDint format, WFDint usage, WFDint count,
                                      WFDEGLImage *images)
{
    void *img;
    uint64_t identity;

    g_state.stats.create_images_calls++;
    g_state.stats.create_images_last_count = count;

    if (device != g_state.dev_handle || !images || count <= 0) {
        return WFD_ERROR_ILLEGAL_ARGUMENT;
    }

    /* Exact VMware SDK limitation: count > 1 fails for primary display formats 6, 8, 9 */
    if ((usage & 1) != 0 && (format == 6 || format == 8 || format == 9) && count > 1) {
        g_state.stats.create_images_split_rejected++;
        return WFD_ERROR_OUT_OF_MEMORY;
    }

    if (count > 1) {
        WFDint i;
        for (i = 0; i < count; i++) {
            uint8_t *p = calloc(1, SDK_IMAGE_SIZE);
            if (!p) {
                return WFD_ERROR_OUT_OF_MEMORY;
            }
            write_i32(p, 0x00, width);
            write_i32(p, 0x04, height);
            write_i32(p, 0x08, format);
            write_u32(p, 0x0c, (uint32_t)usage);
            write_u32(p, 0x10, 0x42u);
            write_u32(p, 0x20, (uint32_t)(width * height * 4));
            write_u64(p, 0x28, (uint64_t)(uintptr_t)p);
            images[i] = p;
            g_state.live_images++;
        }
        return WFD_ERROR_NONE;
    }

    g_state.alloc_seq++;
    if (g_state.fail_on_alloc_seq > 0 && g_state.alloc_seq == g_state.fail_on_alloc_seq) {
        return WFD_ERROR_OUT_OF_MEMORY;
    }
    if (g_state.null_on_alloc_seq > 0 && g_state.alloc_seq == g_state.null_on_alloc_seq) {
        images[0] = NULL;
        return WFD_ERROR_NONE;
    }

    img = calloc(1, SDK_IMAGE_SIZE);
    if (!img) {
        return WFD_ERROR_OUT_OF_MEMORY;
    }
    write_i32(img, 0x00, width);
    write_i32(img, 0x04, height);
    write_i32(img, 0x08, format);
    write_u32(img, 0x0c, (uint32_t)usage);
    write_u32(img, 0x10, 0x42u);
    write_u32(img, 0x20, (uint32_t)(width * height * 4));

    /* Simulate gVmwareDevice+0x190: first usage&1 alloc gets svga_identity unless reg190 set;
     * subsequent usage&1 allocs get shm vaddr (img address) once reg190 flips! */
    if ((usage & 1) != 0 && !g_state.force_reg_mode_190 && g_state.alloc_seq == 1) {
        identity = g_state.svga_identity;
    } else {
        identity = (uint64_t)(uintptr_t)img;
    }
    write_u64(img, 0x28, identity);

    images[0] = img;
    g_state.live_images++;
    return WFD_ERROR_NONE;
}

WFDErrorCode wfdDestroyWFDEGLImagesQNX(WFDDevice device, WFDint count, WFDEGLImage *images)
{
    WFDint i;

    g_state.stats.destroy_images_calls++;
    if (device != g_state.dev_handle) {
        return WFD_ERROR_BAD_HANDLE;
    }
    if (!images || count < 0) {
        return WFD_ERROR_ILLEGAL_ARGUMENT;
    }
    if (count == 0) {
        return WFD_ERROR_NONE;
    }
    for (i = 0; i < count; i++) {
        uint8_t *p = (uint8_t *)images[i];
        /* Mirror libHwWFDvmware.so 0x6e86: dereferences [p+0x48] unconditionally! */
        volatile uint8_t probe = p[0x48];
        (void)probe;
        g_state.stats.destroy_images_total_elements++;
        g_state.live_images--;
        free(p);
    }
    return WFD_ERROR_NONE;
}

WFDSource wfdCreateSourceFromImage(WFDDevice device, WFDPipeline pipeline, WFDEGLImage image,
                                   const WFDint *attribList)
{
    uint32_t usage;
    int32_t fmt;
    uint32_t flags;
    uint64_t id;
    (void)attribList;

    g_state.stats.create_source_calls++;
    if (device != g_state.dev_handle || !image) {
        return 0;
    }
    if (pipeline != g_state.pipe_handles[0]) {
        return 0;
    }

    fmt = read_i32(image, 0x08);
    usage = read_u32(image, 0x0c);
    flags = read_u32(image, 0x10);
    id = read_u64(image, 0x28);
    g_state.stats.last_source_usage = usage;
    g_state.stats.last_source_flags = flags;

    /* VMware primary pipeline rejects client software usage (0x4) -> Screen falls back to SW composite */
    if ((usage & 1u) == 0 || (fmt != 6 && fmt != 9)) {
        g_state.stats.create_source_rejected_usage++;
        return 0;
    }

    /* VMware SDK compares image+0x28 == *(uint32_t *)gSVGA; allows derived +0x10=0x242 */
    if (id != g_state.svga_identity) {
        g_state.stats.create_source_rejected_identity++;
        return 0;
    }

    g_state.stats.create_source_accepted++;
    g_state.source_serial++;
    return g_state.source_serial;
}

WFDSource wfdCreateSourceFromStream(WFDDevice device, WFDPipeline pipeline,
                                    WFDNativeStreamType stream, const WFDint *attribList)
{
    (void)device;
    (void)pipeline;
    (void)stream;
    (void)attribList;
    return 0;
}

void wfdDestroySource(WFDDevice device, WFDSource source)
{
    (void)device;
    (void)source;
    g_state.stats.destroy_source_calls++;
}

void wfdBindSourceToPipeline(WFDDevice device, WFDPipeline pipeline, WFDSource source,
                             WFDTransition transition, const WFDRect *region)
{
    (void)device;
    (void)pipeline;
    (void)source;
    (void)transition;
    (void)region;
    g_state.stats.bind_source_calls++;
}

WFDMask wfdCreateMaskFromImage(WFDDevice device, WFDPipeline pipeline, WFDEGLImage image,
                               const WFDint *attribList)
{
    (void)device;
    (void)pipeline;
    (void)image;
    (void)attribList;
    g_state.stats.mask_calls++;
    return 0;
}

WFDMask wfdCreateMaskFromStream(WFDDevice device, WFDPipeline pipeline,
                                WFDNativeStreamType stream, const WFDint *attribList)
{
    (void)device;
    (void)pipeline;
    (void)stream;
    (void)attribList;
    g_state.stats.mask_calls++;
    return 0;
}

void wfdDestroyMask(WFDDevice device, WFDMask mask)
{
    (void)device;
    (void)mask;
    g_state.stats.mask_calls++;
}

void wfdBindMaskToPipeline(WFDDevice device, WFDPipeline pipeline, WFDMask mask,
                           WFDTransition transition)
{
    (void)device;
    (void)pipeline;
    (void)mask;
    (void)transition;
    g_state.stats.mask_calls++;
}

WFDErrorCode wfdWaitForVSyncQNX(WFDDevice device, WFDPort port)
{
    (void)device;
    (void)port;
    g_state.stats.vsync_calls++;
    return WFD_ERROR_NONE;
}

void wfdDeviceCommit(WFDDevice device, WFDCommitType type, WFDHandle handle)
{
    (void)device;
    (void)type;
    (void)handle;
    g_state.stats.commit_calls++;
}
