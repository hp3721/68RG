#ifndef GR86_LIVE_WIFI_OBSERVER_H
#define GR86_LIVE_WIFI_OBSERVER_H
#include "broker.h"
#include <stdint.h>
#include <stdbool.h>

/* Passive callback for one selected stock broker route. It never writes
 * iAP2, advertises 5703 or contains AP credentials. */
typedef struct {
    cp_broker *broker;
    void *device;
    uint32_t local_id;
    unsigned requests;
    unsigned repeats;
    bool acknowledged;
    bool delivered;
} live_wifi_observer;

bool live_wifi_observer_attach(live_wifi_observer *observer,cp_broker *broker,
                               uint32_t local_id);
bool live_wifi_observer_ack(live_wifi_observer *observer);
bool live_wifi_observer_event(live_wifi_observer *observer);
bool live_wifi_observer_fixture_request(live_wifi_observer *observer,bool selected);
bool live_wifi_observer_fixture_repeat(live_wifi_observer *observer);
bool live_wifi_observer_guard_fixture(void);
void live_wifi_observer_close(live_wifi_observer *observer);
#endif
