#ifndef GR86_AP_ELEMENTS_H
#define GR86_AP_ELEMENTS_H
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

/* R22 23.2.5.2.8-9 and 55.11. Network type 0, no Internet,
 * venue group 10 (vehicle), type 1 (automobile/truck). */
static const uint8_t interworking[] = {107, 3, 0, 10, 1};
struct ap_radio_ids {
    uint8_t bt[6], primary[6];
};
static inline bool valid_radio_ids(const struct ap_radio_ids *ids)
{
    static const uint8_t zero[6] = {0}, ff[6] = {255, 255, 255, 255, 255, 255};
    return memcmp(ids->bt, zero, 6) && memcmp(ids->bt, ff, 6) && !(ids->primary[0] & 3) &&
           memcmp(ids->primary, zero, 6);
}
/* Exactly the packed IE bytes. No string terminators on the wire. */
struct device_ie {
    uint8_t header[6], flags[4], name_tl[2];
    char name[12];
    uint8_t maker_tl[2];
    char maker[5];
    uint8_t model_tl[2];
    char model[9];
    uint8_t oui_tl[2], oui[3], bt_tl[2], bt[6], device_tl[2], device[6];
};
static inline void make_device_ie(struct device_ie *ie, const struct ap_radio_ids *ids)
{
    *ie = (struct device_ie){.header = {221, sizeof(*ie) - 2, 0, 0xa0, 0x40, 0},
                             .flags = {0, 2, 0, 0x22},
                             .name_tl = {1, sizeof ie->name},
                             .name = "GR86Wireless",
                             .maker_tl = {2, sizeof ie->maker},
                             .maker = "DENSO",
                             .model_tl = {3, sizeof ie->model},
                             .model = "TG1CMM160",
                             .oui_tl = {4, 3},
                             .bt_tl = {6, 6},
                             .device_tl = {7, 6}};
    memcpy(ie->oui, ids->primary, 3);
    memcpy(ie->bt, ids->bt, 6);
    /* A14 sets core-deviceID from the local TEL Bluetooth address. */
    memcpy(ie->device, ids->bt, 6);
}
enum { EXTRA_BYTES = sizeof interworking + sizeof(struct device_ie) };
#endif
