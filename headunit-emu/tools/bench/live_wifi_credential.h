#ifndef GR86_LIVE_WIFI_CREDENTIAL_H
#define GR86_LIVE_WIFI_CREDENTIAL_H
#include "live_wifi_observer.h"
#include <stdint.h>

/* Guest-only, one-use selected 5702 handoff over the isolated virtio NIC.
 * No AP data is persisted or logged. The host is the AA05/AP authority. */
int live_wifi_credential_listen(void);
bool live_wifi_credential_exchange(live_wifi_observer *observer,int listener,
                                   int control,const uint8_t peer[6],
                                   uint64_t expected_generation,uint64_t route_deadline);
bool live_wifi_credential_guard_fixture(void);
#endif
