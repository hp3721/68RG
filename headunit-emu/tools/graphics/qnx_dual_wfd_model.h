/* Emulator-only OpenWF dual-port model test interface.
 * Uses Khronos OpenWF 1.0 types from source/repos/OpenWFD (Khronos Free Use).
 * This is not a QNX Screen board driver: QNX's WFDEGLImage ABI is unresolved.
 */
#ifndef GR86_DUAL_WFD_MODEL_H
#define GR86_DUAL_WFD_MODEL_H

#include <stdint.h>
/* The Khronos platform header defaults to Windows dllimport for clients.
 * This prototype defines the symbols itself and is linked into one test exe.
 */
#ifndef WFD_API_CALL
#define WFD_API_CALL
#endif
#include <WF/wfd.h>

#define GR86_WFD_IMAGE_MAGIC UINT32_C(0x47523836)

typedef struct {
    uint32_t magic;
    uint32_t width;
    uint32_t height;
    uint32_t stride_pixels;
    const uint32_t *rgba;
} gr86_wfd_test_image;

/* Diagnostic readback is deliberately outside the OpenWF API. */
int gr86_wfd_copy_front(WFDint port_id, uint32_t *dst, uint32_t dst_pixels);
uint64_t gr86_wfd_front_hash(WFDint port_id);
uint32_t gr86_wfd_front_generation(WFDint port_id);

#endif
