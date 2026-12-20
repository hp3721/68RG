#ifndef GR86_IAP_TRANSPORT_COUNTS_H
#define GR86_IAP_TRANSPORT_COUNTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Zero initialize for each stock broker connection. Serialize the three
 * totals only. A local registration says nothing about the phone, receiver
 * authorization, socket connection, or whether iAP2 data was exchanged. */
typedef struct {
    uint64_t adds,removals,ambiguous;
    /* Private correlation state. Never log or export the whole struct. */
    uint32_t active_id;
    bool waiting_clear;
} gr86_iap_transport_counts;

/* Use the borrowed A14 device-list callback synchronously. bytes is the
 * independently checked record length less the 12-byte service header.
 * Stage on a copy and commit only after successful stock event dispatch.
 * Never use these totals to select, submit or release a route. */
void gr86_iap_transport_list(gr86_iap_transport_counts *,const void *list,size_t bytes);
void gr86_iap_transport_detach(gr86_iap_transport_counts *,uint32_t local_id);

#endif
