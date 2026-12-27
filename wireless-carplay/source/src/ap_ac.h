#ifndef GR86_AP_AC_H
#define GR86_AP_AC_H
#include <stdint.h>
/* Complete local AP table shared by the MIB encoder and RouterCtrl packer.
 * Broadcast (client) parameters have a different table. */
struct ap_ac_params {
    uint8_t cwmin, cwmax, aifs, acm;
    uint16_t txop;
};
static const struct ap_ac_params ap_ac[4] = {
    {4, 6, 3, 0, 0}, {4, 10, 7, 0, 0}, {3, 4, 1, 0, 94}, {2, 3, 1, 0, 47}};
#endif
