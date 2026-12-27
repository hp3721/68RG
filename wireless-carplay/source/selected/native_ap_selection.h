#ifndef GR86_NATIVE_AP_SELECTION_H
#define GR86_NATIVE_AP_SELECTION_H

#include <stdint.h>

#define GR86_AP_SELECTION_SOCKET "gr86.ap-selected.v1"
#define GR86_AP_SELECTION_MAGIC 0x47525345u

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t command;
    uint32_t local_id;
    uint8_t remote[6];
    uint8_t reserved[2];
    uint64_t link_serial;
    uint8_t local_bt[6];
} gr86_ap_selection;

/* The returned descriptor is the selected-session lease. Keep it open
 * until stock iAP2 withdraws or disconnects, then close it. */
/* Production event-loop API. Begin submits without waiting for the prior
 * generation to restore; poll this descriptor alongside stock withdrawal.
 * Ack returns 0 pending, 1 accepted, -1 failed. Close cancels at any stage. */
int gr86_ap_select_begin(uint32_t local_id, const uint8_t remote[6], uint64_t link_serial,
                         const uint8_t local_bt[6]);
int gr86_ap_select_ack(int fd);

#endif
