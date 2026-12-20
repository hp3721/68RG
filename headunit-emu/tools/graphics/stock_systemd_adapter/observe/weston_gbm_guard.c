/* Emulator-only guard for the nested Pixman Weston display.
 * The factory ivi_share importer calls GBM even though this QEMU backend has
 * no GBM device. A failed import lets the stock controller report its normal
 * error without jumping through the uninitialized device function pointer.
 * This library is scoped to Weston and must never be packaged for a car. */
#include <stdint.h>

struct gbm_bo;
struct gbm_device;

__attribute__((visibility("default")))
struct gbm_bo *gbm_bo_import(struct gbm_device *device, uint32_t type,
                             void *buffer, uint32_t flags)
{
    (void)device;
    (void)type;
    (void)buffer;
    (void)flags;
    return (struct gbm_bo *)0;
}
