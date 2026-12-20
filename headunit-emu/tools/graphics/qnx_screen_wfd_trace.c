/* Passive, process-scoped QNX 7 Screen WFD trace for the VMware SDK board.
 * Standard signatures: Khronos OpenWF Display 1.0. QNX extension signatures:
 * checked against the SDK x86_64 libHwWFDvmware.so call ABI. No arguments,
 * results, images, or WFD error state are changed. Do not install in firmware.
 */
#include <WF/wfd.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/uio.h>
#include <unistd.h>

static WFDEGLImage known_images[64];
static unsigned known_image_ids[64];
static unsigned known_count;
static unsigned next_image_id;
static __thread int pending_present_reservation;

/* Checked against the SDK libvmwsvga.so: gSVGA+0x10 points to the mapped
 * FIFO, whose dwords 2/3 are NEXT_CMD/STOP. +0xa0 is the reservation size and
 * +0xa4 selects its staging buffer. These are observed only, never written. */
static void present_fifo_snapshot(uint32_t *next_cmd, uint32_t *stop,
                                  uint32_t *pending, unsigned *staged) {
    uint8_t *svga = (uint8_t *)dlsym(RTLD_NEXT, "gSVGA");
    uint8_t *fifo = NULL;
    *next_cmd = *stop = *pending = 0;
    *staged = 0;
    if (!svga) return;
    memcpy(&fifo, svga + 0x10, sizeof(fifo));
    memcpy(pending, svga + 0xa0, sizeof(*pending));
    *staged = svga[0xa4];
    if (!fifo) return;
    memcpy(next_cmd, fifo + 0x08, sizeof(*next_cmd));
    memcpy(stop, fifo + 0x0c, sizeof(*stop));
}

static int image_is_known(WFDEGLImage image) {
    unsigned i;
    for (i = 0; i < known_count; ++i)
        if (known_images[i] == image) return 1;
    return 0;
}
static unsigned image_id(WFDEGLImage image) {
    unsigned i;
    for (i = 0; i < known_count; ++i)
        if (known_images[i] == image) return known_image_ids[i];
    return 0;
}
static unsigned metadata_match_id(WFDEGLImage image, unsigned *matches) {
    unsigned i, first = 0;
    *matches = 0;
    if (!image) return 0;
    for (i = 0; i < known_count; ++i) {
        /* Compare only SDK-validated record metadata. Do not compare or log
         * embedded CPU pointers, physical addresses, or pixel contents. */
        if (!memcmp(image, known_images[i], 0x14) &&
            !memcmp((const uint8_t *)image + 0x20,
                    (const uint8_t *)known_images[i] + 0x20, 4) &&
            !memcmp((const uint8_t *)image + 0x28,
                    (const uint8_t *)known_images[i] + 0x28, 8)) {
            if (!first) first = known_image_ids[i];
            ++*matches;
        }
    }
    return first;
}
static void remember_image(WFDEGLImage image) {
    if (image && !image_is_known(image) && known_count < 64) {
        known_images[known_count] = image;
        known_image_ids[known_count] = ++next_image_id;
        known_count++;
    }
}
static void forget_images(WFDint count, WFDEGLImage *images) {
    int i;
    unsigned j;
    if (!images || count <= 0) return;
    for (i = 0; i < count; ++i) {
        for (j = 0; j < known_count; ++j) {
            if (known_images[j] == images[i]) {
                --known_count;
                known_images[j] = known_images[known_count];
                known_image_ids[j] = known_image_ids[known_count];
                break;
            }
        }
    }
}

static void trace_line(const char *line, int length) {
    const char *path = getenv("GR86_WFD_TRACE_PATH");
    int fd, saved = errno;
    if (!path || !*path || length <= 0 || length >= 256) return;
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd >= 0) {
        (void)write(fd, line, (size_t)length);
        (void)close(fd);
    }
    errno = saved;
}

__attribute__((constructor)) static void trace_process_loaded(void) {
    char line[80];
    int length = snprintf(line, sizeof(line),
                          "GR86_WFD_TRACE_LOADED pid=%ld\n", (long)getpid());
    trace_line(line, length);
}

static void trace_image(const char *tag, WFDEGLImage image, int index,
                        int allow_untracked) {
    uint32_t fields[4] = {0, 0, 0, 0}, bytes = 0, flags10 = 0;
    uint64_t identity28 = 0;
    int svga_identity_match = -1;
    unsigned matches = 0, first_match = 0;
    const void *svga;
    char line[256];
    int length;
    if (!image || (!allow_untracked && !image_is_known(image))) return;
    /* The *SDK VMware board* allocates a 0x68-byte record and reads these
     * offsets in wfdCreateSourceFromImage. No pointer/address is logged. */
    memcpy(fields, image, sizeof(fields));
    memcpy(&flags10, (const uint8_t *)image + 0x10, sizeof(flags10));
    memcpy(&bytes, (const uint8_t *)image + 0x20, sizeof(bytes));
    memcpy(&identity28, (const uint8_t *)image + 0x28, sizeof(identity28));
    first_match = metadata_match_id(image, &matches);
    svga = dlsym(RTLD_NEXT, "gSVGA");
    if (svga) {
        uint32_t svga_first = 0;
        memcpy(&svga_first, svga, sizeof(svga_first));
        svga_identity_match = identity28 == svga_first;
    }
    length = snprintf(line, sizeof(line),
        "GR86_WFD_%s pid=%ld image=%d id=%u match_id=%u matches=%u width=%u height=%u format=%u usage=0x%x flags10=0x%x bytes=%u svga_identity_match=%d\n",
        tag, (long)getpid(), index, image_id(image), first_match, matches,
        fields[0], fields[1], fields[2], fields[3], flags10, bytes,
        svga_identity_match);
    trace_line(line, length);
}

WFDint wfdEnumerateDevices(WFDint *ids, WFDint count, const WFDint *filter) {
    static WFDint (*next)(WFDint *, WFDint, const WFDint *);
    static unsigned logged;
    WFDint result;
    int saved, length;
    char line[256];
    if (!next) next = (WFDint (*)(WFDint *, WFDint, const WFDint *))
        dlsym(RTLD_NEXT, "wfdEnumerateDevices");
    if (!next) return 0;
    result = next(ids, count, filter);
    saved = errno;
    if (__sync_fetch_and_add(&logged, 1) < 16) {
        length = snprintf(line, sizeof(line),
            "GR86_WFD_ENUM_DEVICES count=%d result=%d id0=%d\n",
            count, result, ids && count > 0 && result > 0 ? ids[0] : -1);
        trace_line(line, length);
    }
    errno = saved;
    return result;
}

WFDDevice wfdCreateDevice(WFDint id, const WFDint *attrs) {
    static WFDDevice (*next)(WFDint, const WFDint *);
    WFDDevice result;
    int saved, length;
    char line[256];
    if (!next) next = (WFDDevice (*)(WFDint, const WFDint *))
        dlsym(RTLD_NEXT, "wfdCreateDevice");
    if (!next) return 0;
    result = next(id, attrs);
    saved = errno;
    length = snprintf(line, sizeof(line),
        "GR86_WFD_CREATE_DEVICE id=%d handle=%u\n", id, result);
    trace_line(line, length);
    errno = saved;
    return result;
}

WFDint wfdEnumeratePorts(WFDDevice dev, WFDint *ids, WFDint count,
                         const WFDint *filter) {
    static WFDint (*next)(WFDDevice, WFDint *, WFDint, const WFDint *);
    static unsigned logged;
    WFDint result;
    int saved, length;
    char line[256];
    if (!next) next = (WFDint (*)(WFDDevice, WFDint *, WFDint,
                                  const WFDint *))dlsym(RTLD_NEXT,
                                  "wfdEnumeratePorts");
    if (!next) return 0;
    result = next(dev, ids, count, filter);
    saved = errno;
    if (__sync_fetch_and_add(&logged, 1) < 32) {
        length = snprintf(line, sizeof(line),
            "GR86_WFD_ENUM_PORTS dev=%u count=%d result=%d id0=%d id1=%d\n",
            dev, count, result,
            ids && count > 0 && result > 0 ? ids[0] : -1,
            ids && count > 1 && result > 1 ? ids[1] : -1);
        trace_line(line, length);
    }
    errno = saved;
    return result;
}

WFDPort wfdCreatePort(WFDDevice dev, WFDint id, const WFDint *attrs) {
    static WFDPort (*next)(WFDDevice, WFDint, const WFDint *);
    WFDPort result;
    int saved, length;
    char line[256];
    if (!next) next = (WFDPort (*)(WFDDevice, WFDint, const WFDint *))
        dlsym(RTLD_NEXT, "wfdCreatePort");
    if (!next) return 0;
    result = next(dev, id, attrs);
    saved = errno;
    length = snprintf(line, sizeof(line),
        "GR86_WFD_CREATE_PORT dev=%u id=%d handle=%u\n", dev, id, result);
    trace_line(line, length);
    errno = saved;
    return result;
}

WFDint wfdGetPortModes(WFDDevice dev, WFDPort port,
                       WFDPortMode *modes, WFDint count) {
    static WFDint (*next)(WFDDevice, WFDPort, WFDPortMode *, WFDint);
    WFDint result;
    int saved, length;
    char line[256];
    if (!next) next = (WFDint (*)(WFDDevice, WFDPort, WFDPortMode *, WFDint))
        dlsym(RTLD_NEXT, "wfdGetPortModes");
    if (!next) return 0;
    result = next(dev, port, modes, count);
    saved = errno;
    length = snprintf(line, sizeof(line),
        "GR86_WFD_PORT_MODES dev=%u port=%u count=%d result=%d mode0=%u\n",
        dev, port, count, result,
        modes && count > 0 && result > 0 ? modes[0] : 0);
    trace_line(line, length);
    errno = saved;
    return result;
}

/* This seven-argument QNX extension shape is present in the SDK board's
 * SysV x86_64 entry: device, width, height, format, usage, count, images. */
WFDErrorCode wfdCreateWFDEGLImagesQNX(WFDDevice dev, WFDint width,
    WFDint height, WFDint format, WFDint usage, WFDint count,
    WFDEGLImage *images) {
    static WFDErrorCode (*next)(WFDDevice, WFDint, WFDint, WFDint,
                                WFDint, WFDint, WFDEGLImage *);
    WFDErrorCode result;
    int saved, length, i;
    char line[256];
    if (!next) next = (WFDErrorCode (*)(WFDDevice, WFDint, WFDint,
                                       WFDint, WFDint, WFDint, WFDEGLImage *))
        dlsym(RTLD_NEXT, "wfdCreateWFDEGLImagesQNX");
    if (!next) return WFD_ERROR_NOT_SUPPORTED;
    result = next(dev, width, height, format, usage, count, images);
    saved = errno;
    length = snprintf(line, sizeof(line),
        "GR86_WFD_ALLOC pid=%ld dev=%u size=%dx%d format=%d usage=0x%x count=%d result=%d\n",
        (long)getpid(), dev, width, height, format, usage, count, result);
    trace_line(line, length);
    if (result == WFD_ERROR_NONE && images && count > 0) {
        for (i = 0; i < count; ++i) remember_image(images[i]);
        for (i = 0; i < count && i < 3; ++i)
            trace_image("ALLOC_META", images[i], i, 0);
    }
    errno = saved;
    return result;
}

WFDErrorCode wfdDestroyWFDEGLImagesQNX(WFDDevice dev, WFDint count,
                                        WFDEGLImage *images) {
    static WFDErrorCode (*next)(WFDDevice, WFDint, WFDEGLImage *);
    WFDErrorCode result;
    int saved, length;
    char line[256];
    if (!next) next = (WFDErrorCode (*)(WFDDevice, WFDint, WFDEGLImage *))
        dlsym(RTLD_NEXT, "wfdDestroyWFDEGLImagesQNX");
    if (!next) return WFD_ERROR_NOT_SUPPORTED;
    forget_images(count, images);
    result = next(dev, count, images);
    saved = errno;
    length = snprintf(line, sizeof(line),
        "GR86_WFD_FREE dev=%u count=%d result=%d\n", dev, count, result);
    trace_line(line, length);
    errno = saved;
    return result;
}

WFDSource wfdCreateSourceFromImage(WFDDevice dev, WFDPipeline pipeline,
    WFDEGLImage image, const WFDint *attrs) {
    static WFDSource (*next)(WFDDevice, WFDPipeline, WFDEGLImage,
                             const WFDint *);
    WFDSource result;
    int saved, length;
    char line[256];
    if (!next) next = (WFDSource (*)(WFDDevice, WFDPipeline,
                                    WFDEGLImage, const WFDint *))
        dlsym(RTLD_NEXT, "wfdCreateSourceFromImage");
    if (!next) return 0;
    result = next(dev, pipeline, image, attrs);
    saved = errno;
    length = snprintf(line, sizeof(line),
        "GR86_WFD_SOURCE pid=%ld dev=%u pipeline=%u image_id=%u result=%u\n",
        (long)getpid(), dev, pipeline, image_id(image), result);
    trace_line(line, length);
    if (image && result) trace_image("SOURCE_META", image, 0, 1);
    errno = saved;
    return result;
}

void wfdBindPipelineToPort(WFDDevice dev, WFDPort port,
                           WFDPipeline pipeline) {
    static void (*next)(WFDDevice, WFDPort, WFDPipeline);
    static unsigned logged;
    char line[256];
    int saved, length;
    if (!next) next = (void (*)(WFDDevice, WFDPort, WFDPipeline))
        dlsym(RTLD_NEXT, "wfdBindPipelineToPort");
    if (!next) return;
    next(dev, port, pipeline);
    saved = errno;
    if (__sync_fetch_and_add(&logged, 1) < 64) {
        length = snprintf(line, sizeof(line),
            "GR86_WFD_BIND_PIPELINE dev=%u port=%u pipeline=%u\n",
            dev, port, pipeline);
        trace_line(line, length);
    }
    errno = saved;
}

void wfdBindSourceToPipeline(WFDDevice dev, WFDPipeline pipeline,
                             WFDSource source, WFDTransition transition,
                             const WFDRect *region) {
    static void (*next)(WFDDevice, WFDPipeline, WFDSource,
                        WFDTransition, const WFDRect *);
    static unsigned logged;
    char line[256];
    int saved, length;
    if (!next) next = (void (*)(WFDDevice, WFDPipeline, WFDSource,
                                WFDTransition, const WFDRect *))
        dlsym(RTLD_NEXT, "wfdBindSourceToPipeline");
    if (!next) return;
    next(dev, pipeline, source, transition, region);
    saved = errno;
    if (__sync_fetch_and_add(&logged, 1) < 128) {
        length = snprintf(line, sizeof(line),
            "GR86_WFD_BIND_SOURCE dev=%u pipeline=%u source=%u transition=0x%x region=%d\n",
            dev, pipeline, source, transition, region != NULL);
        trace_line(line, length);
    }
    errno = saved;
}

/* The QNX7 VMware WFD's PLT call passes fd, private opcode, payload and
 * payload length in the four SysV argument registers. Do not inspect data. */
int vmwgfx_command_write(int fd, int opcode, const void *payload, int length) {
    static int (*next)(int, int, const void *, int);
    static unsigned logged;
    int result, saved, text_length;
    char line[256];
    if (!next) next = (int (*)(int, int, const void *, int))
        dlsym(RTLD_NEXT, "vmwgfx_command_write");
    if (!next) return -1;
    result = next(fd, opcode, payload, length);
    saved = errno;
    if ((opcode == 0xf2 || opcode == 0xc8) &&
        __sync_fetch_and_add(&logged, 1) < 128) {
        text_length = snprintf(line, sizeof(line),
            "GR86_VMWGFX_COMMAND opcode=0x%x length=%d result=%d failure_errno=%d\n",
            opcode, length, result, result < 0 ? saved : 0);
        trace_line(line, text_length);
    }
    errno = saved;
    return result;
}

/* libHwWFDvmware calls an in-DSO vmwgfx_command_write trampoline, so its
 * symbol cannot be relied on for preload interposition. libvmwsvga's
 * MsgSendvs import is dynamically relocated. Observe only the validated
 * VMware request envelope for framebuffer opcodes f2/c8. */
long MsgSendvs(int coid, const struct iovec *siov, size_t sparts,
               void *rmsg, size_t rbytes) {
    static long (*next)(int, const struct iovec *, size_t, void *, size_t);
    static unsigned logged;
    uint32_t envelope[3] = {0, 0, 0};
    int observe = 0, saved, length;
    long result;
    char line[256];
    if (!next) next = (long (*)(int, const struct iovec *, size_t,
                               void *, size_t))dlsym(RTLD_NEXT, "MsgSendvs");
    if (!next) return -1;
    if (siov && sparts > 0 && siov[0].iov_base &&
        siov[0].iov_len >= sizeof(envelope)) {
        memcpy(envelope, siov[0].iov_base, sizeof(envelope));
        observe = envelope[0] == UINT32_C(0x7f9e2b4e) &&
                  (envelope[1] == UINT32_C(0xc8) ||
                   envelope[1] == UINT32_C(0xf2));
    }
    result = next(coid, siov, sparts, rmsg, rbytes);
    saved = errno;
    if (observe && __sync_fetch_and_add(&logged, 1) < 128) {
        length = snprintf(line, sizeof(line),
            "GR86_VMWGFX_MSG opcode=0x%x result=%ld failure_errno=%d parts=%zu payload_bytes=%zu\n",
            envelope[1], result, result < 0 ? saved : 0, sparts,
            sparts > 1 ? siov[1].iov_len : 0);
        trace_line(line, length);
    }
    errno = saved;
    return result;
}

/* gpu_drv imports this QNX7 libvmwsvga symbol through a JUMP_SLOT. The
 * SDK implementation at 0x3b00 consumes sid and rect count, then writes the
 * reserved rectangle pointer through the second argument. Log no pixels. */
void SVGA3D_BeginPresent(uint32_t sid, void **rects, uint32_t rect_count) {
    static void (*next)(uint32_t, void **, uint32_t);
    static unsigned logged;
    char line[256];
    int saved, length;
    uint32_t command = 0, payload = 0, command_sid = 0;
    uint32_t next_cmd, stop, pending;
    unsigned staged;
    if (!next) next = (void (*)(uint32_t, void **, uint32_t))
        dlsym(RTLD_NEXT, "SVGA3D_BeginPresent");
    if (!next) return;
    next(sid, rects, rect_count);
    saved = errno;
    pending_present_reservation = 1;
    if (rects && *rects) {
        const uint8_t *header = (const uint8_t *)*rects - 12;
        memcpy(&command, header, sizeof(command));
        memcpy(&payload, header + 4, sizeof(payload));
        memcpy(&command_sid, header + 8, sizeof(command_sid));
    }
    present_fifo_snapshot(&next_cmd, &stop, &pending, &staged);
    if (__sync_fetch_and_add(&logged, 1) < 64) {
        length = snprintf(line, sizeof(line),
            "GR86_VMWGFX_BEGIN_PRESENT pid=%ld sid=%u rects=%u cmd=%u payload=%u header_sid=%u next=0x%x stop=0x%x pending=%u staged=%u\n",
            (long)getpid(), sid, rect_count, command, payload, command_sid,
            next_cmd, stop, pending, staged);
        if (length > 0 && (size_t)length < sizeof(line))
            trace_line(line, length);
    }
    errno = saved;
}

/* In the shipped libvmwsvga.so, SVGA_FIFOCommitAll at 0x24d0 reads the
 * pending byte count from exported gSVGA+0xa0, then tail-calls Commit.
 * The functions are void. Observe only this count and call completion. */
void SVGA_FIFOCommitAll(void) {
    static void (*next)(void);
    uint32_t pending = 0, afterward = 0, next_before, stop_before;
    uint32_t next_after, stop_after;
    unsigned staged_before, staged_after;
    int saved, length;
    char line[256];
    if (!next) next = (void (*)(void))dlsym(RTLD_NEXT, "SVGA_FIFOCommitAll");
    if (!next) return;
    present_fifo_snapshot(&next_before, &stop_before, &pending, &staged_before);
    next();
    saved = errno;
    present_fifo_snapshot(&next_after, &stop_after, &afterward, &staged_after);
    if (pending_present_reservation) {
        pending_present_reservation = 0;
        length = snprintf(line, sizeof(line),
            "GR86_VMWGFX_FIFO_COMMIT_ALL pid=%ld bytes_before=%u bytes_after=%u next_before=0x%x next_after=0x%x stop_before=0x%x stop_after=0x%x staged_before=%u staged_after=%u returned=1\n",
            (long)getpid(), pending, afterward, next_before, next_after,
            stop_before, stop_after, staged_before, staged_after);
        if (length > 0 && (size_t)length < sizeof(line))
            trace_line(line, length);
    }
    errno = saved;
}

void SVGA_FIFOCommit(uint32_t bytes) {
    static void (*next)(uint32_t);
    int saved, length;
    char line[128];
    if (!next) next = (void (*)(uint32_t))dlsym(RTLD_NEXT, "SVGA_FIFOCommit");
    if (!next) return;
    next(bytes);
    saved = errno;
    if (pending_present_reservation) {
        pending_present_reservation = 0;
        length = snprintf(line, sizeof(line),
            "GR86_VMWGFX_FIFO_COMMIT pid=%ld bytes=%u returned=1\n",
            (long)getpid(), bytes);
        trace_line(line, length);
    }
    errno = saved;
}

void wfdDeviceCommit(WFDDevice dev, WFDCommitType type, WFDHandle handle) {
    static void (*next)(WFDDevice, WFDCommitType, WFDHandle);
    static unsigned logged;
    int saved, length;
    char line[256];
    if (!next) next = (void (*)(WFDDevice, WFDCommitType, WFDHandle))
        dlsym(RTLD_NEXT, "wfdDeviceCommit");
    if (!next) return;
    next(dev, type, handle);
    saved = errno;
    if (__sync_fetch_and_add(&logged, 1) < 128) {
        length = snprintf(line, sizeof(line),
            "GR86_WFD_COMMIT dev=%u type=0x%x handle=%u\n",
            dev, type, handle);
        trace_line(line, length);
    }
    errno = saved;
}

/* The wrappers below cover the remaining standard OpenWF calls named by
 * A14 Screen on its startup/commit path. They delegate exactly once and do
 * not call wfdGetError on behalf of Screen. Counts are bounded per symbol. */
#define TRACE_WFD_RET(name, ret_type, declaration, arguments, format, ...) \
ret_type name declaration { \
    static ret_type (*next) declaration; \
    static unsigned logged; \
    ret_type result; \
    int saved; \
    char line[256]; \
    if (!next) next = (ret_type (*) declaration)dlsym(RTLD_NEXT, #name); \
    if (!next) return (ret_type)0; \
    result = next arguments; \
    saved = errno; \
    if (__sync_fetch_and_add(&logged, 1) < 128) { \
        int length = snprintf(line, sizeof(line), \
            "GR86_WFD_CALL %s " format "\n", #name, __VA_ARGS__); \
        trace_line(line, length); \
    } \
    errno = saved; \
    return result; \
}

#define TRACE_WFD_VOID(name, declaration, arguments, format, ...) \
void name declaration { \
    static void (*next) declaration; \
    static unsigned logged; \
    int saved; \
    char line[256]; \
    if (!next) next = (void (*) declaration)dlsym(RTLD_NEXT, #name); \
    if (!next) return; \
    next arguments; \
    saved = errno; \
    if (__sync_fetch_and_add(&logged, 1) < 128) { \
        int length = snprintf(line, sizeof(line), \
            "GR86_WFD_CALL %s " format "\n", #name, __VA_ARGS__); \
        trace_line(line, length); \
    } \
    errno = saved; \
}

TRACE_WFD_RET(wfdGetError, WFDErrorCode, (WFDDevice dev), (dev),
              "dev=%u result=0x%x", dev, result)
TRACE_WFD_RET(wfdGetDeviceAttribi, WFDint,
              (WFDDevice dev, WFDDeviceAttrib attr), (dev, attr),
              "dev=%u attr=0x%x result=%d", dev, attr, result)
TRACE_WFD_RET(wfdGetPortModeAttribi, WFDint,
              (WFDDevice dev, WFDPort port, WFDPortMode mode,
               WFDPortModeAttrib attr), (dev, port, mode, attr),
              "dev=%u port=%u mode=%u attr=0x%x result=%d",
              dev, port, mode, attr, result)
TRACE_WFD_RET(wfdGetPortModeAttribf, WFDfloat,
              (WFDDevice dev, WFDPort port, WFDPortMode mode,
               WFDPortModeAttrib attr), (dev, port, mode, attr),
              "dev=%u port=%u mode=%u attr=0x%x result=%g",
              dev, port, mode, attr, (double)result)
TRACE_WFD_RET(wfdGetCurrentPortMode, WFDPortMode,
              (WFDDevice dev, WFDPort port), (dev, port),
              "dev=%u port=%u result=%u", dev, port, result)
TRACE_WFD_RET(wfdGetPortAttribi, WFDint,
              (WFDDevice dev, WFDPort port, WFDPortConfigAttrib attr),
              (dev, port, attr),
              "dev=%u port=%u attr=0x%x result=%d", dev, port, attr, result)
TRACE_WFD_RET(wfdGetPortAttribf, WFDfloat,
              (WFDDevice dev, WFDPort port, WFDPortConfigAttrib attr),
              (dev, port, attr),
              "dev=%u port=%u attr=0x%x result=%g",
              dev, port, attr, (double)result)
TRACE_WFD_RET(wfdGetPipelineAttribi, WFDint,
              (WFDDevice dev, WFDPipeline pipe, WFDPipelineConfigAttrib attr),
              (dev, pipe, attr),
              "dev=%u pipeline=%u attr=0x%x result=%d", dev, pipe, attr, result)
TRACE_WFD_RET(wfdGetPipelineAttribf, WFDfloat,
              (WFDDevice dev, WFDPipeline pipe, WFDPipelineConfigAttrib attr),
              (dev, pipe, attr),
              "dev=%u pipeline=%u attr=0x%x result=%g",
              dev, pipe, attr, (double)result)
TRACE_WFD_RET(wfdGetEventAttribi, WFDint,
              (WFDDevice dev, WFDEvent event, WFDEventAttrib attr),
              (dev, event, attr),
              "dev=%u event=%u attr=0x%x result=%d", dev, event, attr, result)
TRACE_WFD_RET(wfdGetPipelineLayerOrder, WFDint,
              (WFDDevice dev, WFDPort port, WFDPipeline pipe),
              (dev, port, pipe),
              "dev=%u port=%u pipeline=%u result=%d", dev, port, pipe, result)
TRACE_WFD_RET(wfdGetPipelineTransparency, WFDint,
              (WFDDevice dev, WFDPipeline pipe, WFDbitfield *values,
               WFDint count), (dev, pipe, values, count),
              "dev=%u pipeline=%u count=%d result=%d first=0x%x",
              dev, pipe, count, result,
              values && count > 0 && result > 0 ? values[0] : 0)
TRACE_WFD_RET(wfdCreatePipeline, WFDPipeline,
              (WFDDevice dev, WFDint id, const WFDint *attrs),
              (dev, id, attrs),
              "dev=%u id=%d attrs=%d result=%u", dev, id, attrs != NULL, result)
TRACE_WFD_RET(wfdCreateEvent, WFDEvent,
              (WFDDevice dev, const WFDint *attrs), (dev, attrs),
              "dev=%u attrs=%d result=%u", dev, attrs != NULL, result)
TRACE_WFD_RET(wfdDestroyDevice, WFDErrorCode,
              (WFDDevice dev), (dev),
              "dev=%u result=0x%x", dev, result)
TRACE_WFD_RET(wfdGetDisplayDataFormats, WFDint,
              (WFDDevice dev, WFDPort port, WFDDisplayDataFormat *formats,
               WFDint count), (dev, port, formats, count),
              "dev=%u port=%u count=%d result=%d first=0x%x",
              dev, port, count, result,
              formats && count > 0 && result > 0 ? formats[0] : 0)
TRACE_WFD_RET(wfdGetDisplayData, WFDint,
              (WFDDevice dev, WFDPort port, WFDDisplayDataFormat format,
               WFDuint8 *data, WFDint count), (dev, port, format, data, count),
              "dev=%u port=%u format=0x%x count=%d result=%d",
              dev, port, format, count, result)
TRACE_WFD_RET(wfdGetStrings, WFDint,
              (WFDDevice dev, WFDStringID name, const char **strings,
               WFDint count), (dev, name, strings, count),
              "dev=%u name=0x%x count=%d result=%d",
              dev, name, count, result)
TRACE_WFD_RET(wfdIsExtensionSupported, WFDboolean,
              (WFDDevice dev, const char *extension), (dev, extension),
              "dev=%u extension=%.*s result=%d", dev, 64,
              extension ? extension : "", result)
TRACE_WFD_RET(wfdDeviceEventWait, WFDEventType,
              (WFDDevice dev, WFDEvent event, WFDtime timeout),
              (dev, event, timeout),
              "dev=%u event=%u timeout=%llu result=0x%x",
              dev, event, (unsigned long long)timeout, result)

TRACE_WFD_VOID(wfdSetPortMode,
               (WFDDevice dev, WFDPort port, WFDPortMode mode),
               (dev, port, mode),
               "dev=%u port=%u mode=%u", dev, port, mode)
TRACE_WFD_VOID(wfdSetPortAttribi,
               (WFDDevice dev, WFDPort port, WFDPortConfigAttrib attr,
                WFDint value), (dev, port, attr, value),
               "dev=%u port=%u attr=0x%x value=%d", dev, port, attr, value)
TRACE_WFD_VOID(wfdSetPortAttribf,
               (WFDDevice dev, WFDPort port, WFDPortConfigAttrib attr,
                WFDfloat value), (dev, port, attr, value),
               "dev=%u port=%u attr=0x%x value=%g",
               dev, port, attr, (double)value)
TRACE_WFD_VOID(wfdSetPipelineAttribi,
               (WFDDevice dev, WFDPipeline pipe,
                WFDPipelineConfigAttrib attr, WFDint value),
               (dev, pipe, attr, value),
               "dev=%u pipeline=%u attr=0x%x value=%d", dev, pipe, attr, value)
TRACE_WFD_VOID(wfdSetPipelineAttribf,
               (WFDDevice dev, WFDPipeline pipe,
                WFDPipelineConfigAttrib attr, WFDfloat value),
               (dev, pipe, attr, value),
               "dev=%u pipeline=%u attr=0x%x value=%g",
               dev, pipe, attr, (double)value)
TRACE_WFD_VOID(wfdDestroyPort, (WFDDevice dev, WFDPort port),
               (dev, port), "dev=%u port=%u", dev, port)
TRACE_WFD_VOID(wfdDestroyPipeline, (WFDDevice dev, WFDPipeline pipe),
               (dev, pipe), "dev=%u pipeline=%u", dev, pipe)
TRACE_WFD_VOID(wfdDestroySource, (WFDDevice dev, WFDSource source),
               (dev, source), "dev=%u source=%u", dev, source)
TRACE_WFD_VOID(wfdDestroyEvent, (WFDDevice dev, WFDEvent event),
               (dev, event), "dev=%u event=%u", dev, event)
TRACE_WFD_VOID(wfdSetPipelineTSColor,
               (WFDDevice dev, WFDPipeline pipe, WFDTSColorFormat format,
                WFDint count, const void *color),
               (dev, pipe, format, count, color),
               "dev=%u pipeline=%u format=0x%x count=%d has_color=%d",
               dev, pipe, format, count, color != NULL)

#undef TRACE_WFD_RET
#undef TRACE_WFD_VOID

WFDint wfdEnumeratePipelines(WFDDevice dev, WFDint *ids, WFDint count,
                              const WFDint *filter) {
    static WFDint (*next)(WFDDevice, WFDint *, WFDint, const WFDint *);
    static unsigned logged;
    WFDint result;
    int saved;
    char line[256];
    if (!next) next = (WFDint (*)(WFDDevice, WFDint *, WFDint,
                                  const WFDint *))dlsym(RTLD_NEXT,
                                  "wfdEnumeratePipelines");
    if (!next) return 0;
    result = next(dev, ids, count, filter);
    saved = errno;
    if (__sync_fetch_and_add(&logged, 1) < 32) {
        int length = snprintf(line, sizeof(line),
            "GR86_WFD_ENUM_PIPELINES dev=%u count=%d result=%d id0=%d id1=%d id2=%d\n",
            dev, count, result,
            ids && count > 0 && result > 0 ? ids[0] : -1,
            ids && count > 1 && result > 1 ? ids[1] : -1,
            ids && count > 2 && result > 2 ? ids[2] : -1);
        trace_line(line, length);
    }
    errno = saved;
    return result;
}

/* Vector getters/setters log bounded scalar metadata, never pointer values. */
#define TRACE_WFD_GET_IV(name, object_type) \
void name(WFDDevice dev, object_type object, \
          WFDPortConfigAttrib attr, WFDint count, WFDint *values) { \
    static void (*next)(WFDDevice, object_type, WFDPortConfigAttrib, \
                        WFDint, WFDint *); \
    static unsigned logged; \
    int saved; \
    char line[256]; \
    if (!next) next = (void (*)(WFDDevice, object_type, \
        WFDPortConfigAttrib, WFDint, WFDint *))dlsym(RTLD_NEXT, #name); \
    if (!next) return; \
    next(dev, object, attr, count, values); \
    saved = errno; \
    if (__sync_fetch_and_add(&logged, 1) < 128) { \
        int length = snprintf(line, sizeof(line), \
            "GR86_WFD_CALL %s dev=%u object=%u attr=0x%x count=%d v0=%d v1=%d v2=%d v3=%d\n", \
            #name, dev, object, attr, count, \
            values && count > 0 ? values[0] : 0, \
            values && count > 1 ? values[1] : 0, \
            values && count > 2 ? values[2] : 0, \
            values && count > 3 ? values[3] : 0); \
        trace_line(line, length); \
    } \
    errno = saved; \
}

#define TRACE_WFD_SET_IV(name, object_type, attr_type) \
void name(WFDDevice dev, object_type object, \
          attr_type attr, WFDint count, const WFDint *values) { \
    static void (*next)(WFDDevice, object_type, attr_type, \
                        WFDint, const WFDint *); \
    static unsigned logged; \
    int saved; \
    char line[256]; \
    if (!next) next = (void (*)(WFDDevice, object_type, attr_type, \
        WFDint, const WFDint *))dlsym(RTLD_NEXT, #name); \
    if (!next) return; \
    next(dev, object, attr, count, values); \
    saved = errno; \
    if (__sync_fetch_and_add(&logged, 1) < 128) { \
        int length = snprintf(line, sizeof(line), \
            "GR86_WFD_CALL %s dev=%u object=%u attr=0x%x count=%d v0=%d v1=%d v2=%d v3=%d\n", \
            #name, dev, object, attr, count, \
            values && count > 0 ? values[0] : 0, \
            values && count > 1 ? values[1] : 0, \
            values && count > 2 ? values[2] : 0, \
            values && count > 3 ? values[3] : 0); \
        trace_line(line, length); \
    } \
    errno = saved; \
}

TRACE_WFD_GET_IV(wfdGetPortAttribiv, WFDPort)
TRACE_WFD_SET_IV(wfdSetPortAttribiv, WFDPort, WFDPortConfigAttrib)
TRACE_WFD_SET_IV(wfdSetPipelineAttribiv, WFDPipeline, WFDPipelineConfigAttrib)

#undef TRACE_WFD_GET_IV
#undef TRACE_WFD_SET_IV

void wfdGetPipelineAttribiv(WFDDevice dev, WFDPipeline pipe,
                            WFDPipelineConfigAttrib attr, WFDint count,
                            WFDint *values) {
    static void (*next)(WFDDevice, WFDPipeline, WFDPipelineConfigAttrib,
                        WFDint, WFDint *);
    static unsigned logged;
    int saved;
    char line[256];
    if (!next) next = (void (*)(WFDDevice, WFDPipeline,
        WFDPipelineConfigAttrib, WFDint, WFDint *))
        dlsym(RTLD_NEXT, "wfdGetPipelineAttribiv");
    if (!next) return;
    next(dev, pipe, attr, count, values);
    saved = errno;
    if (__sync_fetch_and_add(&logged, 1) < 128) {
        int length = snprintf(line, sizeof(line),
            "GR86_WFD_CALL wfdGetPipelineAttribiv dev=%u pipeline=%u attr=0x%x count=%d v0=%d v1=%d v2=%d v3=%d\n",
            dev, pipe, attr, count,
            values && count > 0 ? values[0] : 0,
            values && count > 1 ? values[1] : 0,
            values && count > 2 ? values[2] : 0,
            values && count > 3 ? values[3] : 0);
        trace_line(line, length);
    }
    errno = saved;
}

#define TRACE_WFD_GET_FV(name, object_type, attr_type) \
void name(WFDDevice dev, object_type object, \
          attr_type attr, WFDint count, WFDfloat *values) { \
    static void (*next)(WFDDevice, object_type, attr_type, \
                        WFDint, WFDfloat *); \
    static unsigned logged; \
    int saved; \
    char line[256]; \
    if (!next) next = (void (*)(WFDDevice, object_type, attr_type, \
        WFDint, WFDfloat *))dlsym(RTLD_NEXT, #name); \
    if (!next) return; \
    next(dev, object, attr, count, values); \
    saved = errno; \
    if (__sync_fetch_and_add(&logged, 1) < 128) { \
        int length = snprintf(line, sizeof(line), \
            "GR86_WFD_CALL %s dev=%u object=%u attr=0x%x count=%d v0=%g v1=%g v2=%g v3=%g\n", \
            #name, dev, object, attr, count, \
            values && count > 0 ? (double)values[0] : 0.0, \
            values && count > 1 ? (double)values[1] : 0.0, \
            values && count > 2 ? (double)values[2] : 0.0, \
            values && count > 3 ? (double)values[3] : 0.0); \
        trace_line(line, length); \
    } \
    errno = saved; \
}

TRACE_WFD_GET_FV(wfdGetPortAttribfv, WFDPort, WFDPortConfigAttrib)
TRACE_WFD_GET_FV(wfdGetPipelineAttribfv, WFDPipeline,
                 WFDPipelineConfigAttrib)

#undef TRACE_WFD_GET_FV

/* The SDK x86_64 wfdWaitForVSyncQNX entry at 0x5a90 validates arg1 against
 * the device handle and arg2 against its port handle, then returns a WFD
 * error code. This two-argument form is not in the public OpenWF header. */
WFDErrorCode wfdWaitForVSyncQNX(WFDDevice dev, WFDPort port) {
    static WFDErrorCode (*next)(WFDDevice, WFDPort);
    static unsigned logged;
    WFDErrorCode result;
    int saved;
    char line[256];
    if (!next) next = (WFDErrorCode (*)(WFDDevice, WFDPort))
        dlsym(RTLD_NEXT, "wfdWaitForVSyncQNX");
    if (!next) return WFD_ERROR_NOT_SUPPORTED;
    result = next(dev, port);
    saved = errno;
    if (__sync_fetch_and_add(&logged, 1) < 16) {
        int length = snprintf(line, sizeof(line),
            "GR86_WFD_VSYNC_QNX dev=%u port=%u result=0x%x\n",
            dev, port, result);
        trace_line(line, length);
    }
    errno = saved;
    return result;
}
