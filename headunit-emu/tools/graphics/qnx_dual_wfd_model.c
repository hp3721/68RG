/* Emulator-only, guest-free WFD ABI model. Never install as a Screen driver.
 * Standard function signatures come from Khronos OpenWF 1.0 wfd.h.
 */
#include "qnx_dual_wfd_model.h"
#include <stdlib.h>
#include <string.h>

enum { GR86_DEVICE = 1, GR86_PORT_CID = 1, GR86_PORT_METER = 2,
       GR86_PIPE_CID = 11, GR86_PIPE_METER = 2,
       GR86_MODE_CID = 101, GR86_MODE_METER = 102,
       GR86_SOURCE_CID = 201, GR86_SOURCE_METER = 202 };

typedef struct {
    WFDint id, width, height;
    WFDPort port_handle;
    WFDPipeline pipeline_handle;
    WFDSource source_handle;
    WFDSource pending_source;
    const gr86_wfd_test_image *image;
    uint32_t *front;
    uint32_t generation;
} gr86_port;

static gr86_port ports[2] = {
    { GR86_PORT_CID, 1600, 480, 0, 0, 0, 0, NULL, NULL, 0 },
    { GR86_PORT_METER, 480, 272, 0, 0, 0, 0, NULL, NULL, 0 }
};
static WFDboolean device_open = WFD_FALSE;
static WFDErrorCode last_error = WFD_ERROR_NONE;

static gr86_port *port_by_id(WFDint id) {
    if (id == GR86_PORT_CID) return &ports[0];
    if (id == GR86_PORT_METER) return &ports[1];
    return NULL;
}
static gr86_port *port_by_handle(WFDPort handle) {
    if (handle == ports[0].port_handle && handle) return &ports[0];
    if (handle == ports[1].port_handle && handle) return &ports[1];
    return NULL;
}
static gr86_port *pipe_by_handle(WFDPipeline handle) {
    if (handle == ports[0].pipeline_handle && handle) return &ports[0];
    if (handle == ports[1].pipeline_handle && handle) return &ports[1];
    return NULL;
}
static WFDboolean valid_device(WFDDevice device) {
    if (device_open && device == GR86_DEVICE) return WFD_TRUE;
    last_error = WFD_ERROR_BAD_DEVICE;
    return WFD_FALSE;
}
static void commit_port(gr86_port *p) {
    const gr86_wfd_test_image *im = p->image;
    uint32_t y;
    if (!p->front || !p->source_handle ||
        p->pending_source != p->source_handle || !im ||
        im->magic != GR86_WFD_IMAGE_MAGIC ||
        im->width != (uint32_t)p->width || im->height != (uint32_t)p->height ||
        im->stride_pixels < im->width || !im->rgba) {
        last_error = WFD_ERROR_INCONSISTENCY;
        return;
    }
    for (y = 0; y < im->height; ++y) {
        memcpy(p->front + y * (uint32_t)p->width,
               im->rgba + y * im->stride_pixels,
               (size_t)p->width * sizeof(uint32_t));
    }
    ++p->generation;
}

WFDint wfdEnumerateDevices(WFDint *ids, WFDint count, const WFDint *filter) {
    if (filter || count < 0 || (count && !ids)) return 0;
    if (count) ids[0] = GR86_DEVICE;
    return 1;
}
WFDDevice wfdCreateDevice(WFDint id, const WFDint *attrs) {
    if (attrs || (id != WFD_DEFAULT_DEVICE_ID && id != GR86_DEVICE)) {
        last_error = WFD_ERROR_ILLEGAL_ARGUMENT;
        return WFD_INVALID_HANDLE;
    }
    device_open = WFD_TRUE;
    return GR86_DEVICE;
}
WFDErrorCode wfdDestroyDevice(WFDDevice device) {
    int i;
    if (!valid_device(device)) return WFD_ERROR_BAD_DEVICE;
    for (i = 0; i < 2; ++i) {
        free(ports[i].front);
        ports[i].front = NULL;
        ports[i].port_handle = 0;
        ports[i].pipeline_handle = 0;
        ports[i].source_handle = 0;
        ports[i].pending_source = 0;
        ports[i].image = NULL;
        ports[i].generation = 0;
    }
    device_open = WFD_FALSE;
    return WFD_ERROR_NONE;
}
WFDErrorCode wfdGetError(WFDDevice device) {
    WFDErrorCode result;
    if (!valid_device(device)) return WFD_ERROR_BAD_DEVICE;
    result = last_error;
    last_error = WFD_ERROR_NONE;
    return result;
}
WFDint wfdGetDeviceAttribi(WFDDevice device, WFDDeviceAttrib attr) {
    if (!valid_device(device)) return 0;
    if (attr == WFD_DEVICE_ID) return GR86_DEVICE;
    last_error = WFD_ERROR_BAD_ATTRIBUTE;
    return 0;
}
WFDint wfdEnumeratePorts(WFDDevice device, WFDint *ids, WFDint count,
                         const WFDint *filter) {
    if (!valid_device(device)) return 0;
    if (filter || count < 0 || (count && !ids)) {
        last_error = WFD_ERROR_ILLEGAL_ARGUMENT;
        return 0;
    }
    if (count > 0) ids[0] = GR86_PORT_CID;
    if (count > 1) ids[1] = GR86_PORT_METER;
    return 2;
}
WFDPort wfdCreatePort(WFDDevice device, WFDint id, const WFDint *attrs) {
    gr86_port *p;
    if (!valid_device(device)) return 0;
    p = port_by_id(id);
    if (!p || attrs) {
        last_error = WFD_ERROR_ILLEGAL_ARGUMENT;
        return 0;
    }
    if (!p->front) {
        p->front = (uint32_t *)calloc((size_t)p->width * p->height,
                                      sizeof(uint32_t));
        if (!p->front) {
            last_error = WFD_ERROR_OUT_OF_MEMORY;
            return 0;
        }
    }
    p->port_handle = (WFDPort)(100 + id);
    return p->port_handle;
}
void wfdDestroyPort(WFDDevice device, WFDPort port) {
    gr86_port *p;
    if (!valid_device(device)) return;
    p = port_by_handle(port);
    if (!p) { last_error = WFD_ERROR_BAD_HANDLE; return; }
    free(p->front);
    p->front = NULL;
    p->port_handle = 0;
}
WFDint wfdGetPortModes(WFDDevice device, WFDPort port,
                       WFDPortMode *modes, WFDint count) {
    gr86_port *p;
    if (!valid_device(device)) return 0;
    p = port_by_handle(port);
    if (!p || count < 0 || (count && !modes)) {
        last_error = WFD_ERROR_BAD_HANDLE;
        return 0;
    }
    if (count) modes[0] = (WFDPortMode)(GR86_MODE_CID + p->id - 1);
    return 1;
}
WFDint wfdGetPortModeAttribi(WFDDevice device, WFDPort port,
                             WFDPortMode mode, WFDPortModeAttrib attr) {
    gr86_port *p;
    if (!valid_device(device)) return 0;
    p = port_by_handle(port);
    if (!p || mode != (WFDPortMode)(GR86_MODE_CID + p->id - 1)) {
        last_error = WFD_ERROR_BAD_HANDLE;
        return 0;
    }
    if (attr == WFD_PORT_MODE_WIDTH) return p->width;
    if (attr == WFD_PORT_MODE_HEIGHT) return p->height;
    if (attr == WFD_PORT_MODE_INTERLACED) return WFD_FALSE;
    last_error = WFD_ERROR_BAD_ATTRIBUTE;
    return 0;
}
WFDfloat wfdGetPortModeAttribf(WFDDevice device, WFDPort port,
                               WFDPortMode mode, WFDPortModeAttrib attr) {
    gr86_port *p;
    if (!valid_device(device)) return 0;
    p = port_by_handle(port);
    if (!p || mode != (WFDPortMode)(GR86_MODE_CID + p->id - 1)) {
        last_error = WFD_ERROR_BAD_HANDLE;
        return 0;
    }
    if (attr == WFD_PORT_MODE_REFRESH_RATE) return p->id == 1 ? 59.0f : 60.0f;
    last_error = WFD_ERROR_BAD_ATTRIBUTE;
    return 0;
}
WFDint wfdGetPortAttribi(WFDDevice device, WFDPort port,
                         WFDPortConfigAttrib attr) {
    gr86_port *p;
    if (!valid_device(device)) return 0;
    p = port_by_handle(port);
    if (!p) { last_error = WFD_ERROR_BAD_HANDLE; return 0; }
    if (attr == WFD_PORT_ID) return p->id;
    if (attr == WFD_PORT_ATTACHED) return WFD_TRUE;
    if (attr == WFD_PORT_DETACHABLE) return WFD_FALSE;
    if (attr == WFD_PORT_TYPE) return WFD_PORT_TYPE_INTERNAL;
    if (attr == WFD_PORT_PIPELINE_ID_COUNT) return 1;
    if (attr == WFD_PORT_POWER_MODE) return WFD_POWER_MODE_ON;
    last_error = WFD_ERROR_BAD_ATTRIBUTE;
    return 0;
}
void wfdGetPortAttribiv(WFDDevice device, WFDPort port,
                        WFDPortConfigAttrib attr, WFDint count, WFDint *out) {
    gr86_port *p;
    if (!valid_device(device)) return;
    p = port_by_handle(port);
    if (!p || !out) { last_error = WFD_ERROR_BAD_HANDLE; return; }
    if (attr == WFD_PORT_NATIVE_RESOLUTION && count >= 2) {
        out[0] = p->width; out[1] = p->height; return;
    }
    if (attr == WFD_PORT_BINDABLE_PIPELINE_IDS && count >= 1) {
        out[0] = p->id == 1 ? GR86_PIPE_CID : GR86_PIPE_METER; return;
    }
    last_error = WFD_ERROR_BAD_ATTRIBUTE;
}
WFDint wfdEnumeratePipelines(WFDDevice device, WFDint *ids,
                             WFDint count, const WFDint *filter) {
    if (!valid_device(device)) return 0;
    if (filter || count < 0 || (count && !ids)) {
        last_error = WFD_ERROR_ILLEGAL_ARGUMENT; return 0;
    }
    if (count > 0) ids[0] = GR86_PIPE_CID;
    if (count > 1) ids[1] = GR86_PIPE_METER;
    return 2;
}
WFDPipeline wfdCreatePipeline(WFDDevice device, WFDint id,
                              const WFDint *attrs) {
    gr86_port *p;
    if (!valid_device(device)) return 0;
    p = id == GR86_PIPE_CID ? &ports[0] :
        id == GR86_PIPE_METER ? &ports[1] : NULL;
    if (!p || attrs) { last_error = WFD_ERROR_ILLEGAL_ARGUMENT; return 0; }
    p->pipeline_handle = (WFDPipeline)(300 + id);
    return p->pipeline_handle;
}
void wfdDestroyPipeline(WFDDevice device, WFDPipeline pipeline) {
    gr86_port *p;
    if (!valid_device(device)) return;
    p = pipe_by_handle(pipeline);
    if (!p) { last_error = WFD_ERROR_BAD_HANDLE; return; }
    p->pipeline_handle = 0;
}
void wfdBindPipelineToPort(WFDDevice device, WFDPort port,
                           WFDPipeline pipeline) {
    gr86_port *p;
    if (!valid_device(device)) return;
    p = port_by_handle(port);
    if (!p || p != pipe_by_handle(pipeline))
        last_error = WFD_ERROR_ILLEGAL_ARGUMENT;
}
WFDSource wfdCreateSourceFromImage(WFDDevice device, WFDPipeline pipeline,
                                   WFDEGLImage image, const WFDint *attrs) {
    gr86_port *p;
    const gr86_wfd_test_image *im = (const gr86_wfd_test_image *)image;
    if (!valid_device(device)) return 0;
    p = pipe_by_handle(pipeline);
    if (!p || !im || attrs || im->magic != GR86_WFD_IMAGE_MAGIC ||
        im->width != (uint32_t)p->width || im->height != (uint32_t)p->height ||
        im->stride_pixels < im->width || !im->rgba) {
        last_error = WFD_ERROR_ILLEGAL_ARGUMENT; return 0;
    }
    p->image = im;
    p->source_handle = (WFDSource)(GR86_SOURCE_CID + p->id - 1);
    return p->source_handle;
}
void wfdDestroySource(WFDDevice device, WFDSource source) {
    int i;
    if (!valid_device(device)) return;
    for (i = 0; i < 2; ++i) if (ports[i].source_handle == source && source) {
        ports[i].source_handle = 0;
        ports[i].pending_source = 0;
        ports[i].image = NULL;
        return;
    }
    last_error = WFD_ERROR_BAD_HANDLE;
}
void wfdBindSourceToPipeline(WFDDevice device, WFDPipeline pipeline,
                             WFDSource source, WFDTransition transition,
                             const WFDRect *region) {
    gr86_port *p;
    if (!valid_device(device)) return;
    p = pipe_by_handle(pipeline);
    if (!p || source != p->source_handle || region ||
        transition != WFD_TRANSITION_IMMEDIATE) {
        last_error = WFD_ERROR_ILLEGAL_ARGUMENT; return;
    }
    p->pending_source = source;
}
void wfdDeviceCommit(WFDDevice device, WFDCommitType type, WFDHandle handle) {
    gr86_port *p;
    if (!valid_device(device)) return;
    if (type == WFD_COMMIT_ENTIRE_DEVICE && handle == 0) {
        commit_port(&ports[0]); commit_port(&ports[1]); return;
    }
    if (type == WFD_COMMIT_ENTIRE_PORT) p = port_by_handle((WFDPort)handle);
    else if (type == WFD_COMMIT_PIPELINE)
        p = pipe_by_handle((WFDPipeline)handle);
    else p = NULL;
    if (!p) { last_error = WFD_ERROR_BAD_HANDLE; return; }
    commit_port(p);
}
int gr86_wfd_copy_front(WFDint id, uint32_t *dst, uint32_t count) {
    gr86_port *p = port_by_id(id);
    uint32_t needed;
    if (!p || !p->front || !dst) return -1;
    needed = (uint32_t)p->width * (uint32_t)p->height;
    if (count < needed) return -1;
    memcpy(dst, p->front, (size_t)needed * sizeof(uint32_t));
    return (int)needed;
}
uint64_t gr86_wfd_front_hash(WFDint id) {
    gr86_port *p = port_by_id(id);
    uint64_t h = UINT64_C(14695981039346656037);
    uint32_t i, n;
    if (!p || !p->front) return 0;
    n = (uint32_t)p->width * (uint32_t)p->height;
    for (i = 0; i < n; ++i) {
        h ^= p->front[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}
uint32_t gr86_wfd_front_generation(WFDint id) {
    gr86_port *p = port_by_id(id);
    return p ? p->generation : 0;
}
