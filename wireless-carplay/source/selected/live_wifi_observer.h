#ifndef GR86_LIVE_WIFI_OBSERVER_H
#define GR86_LIVE_WIFI_OBSERVER_H
#include "broker.h"
#include "../receiver/endpoint.h"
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
    /* Scoped to this subscription and erased on close. */
    bool auth_ok, id_ok, setup;
    uint64_t ap_generation;
    bool repeat_pending;
    bool suppressed; /* terminal identity failure only */
    enum { WIFI_UNREPORTED, WIFI_UNAVAILABLE, WIFI_AVAILABLE, WIFI_INVALID } availability;
    uint64_t request_seq, submitted_seq;
    unsigned notices;
    int endpoint_fd, guard_fd;
    uint8_t local_bt[6];
    char phone_usb[41]; /* Optional 4E0E field, never logged. */
    struct receiver_info receiver;
    bool session_available, receiver_ready, start_sent;
} live_wifi_observer;

bool dispatch_device_state(live_wifi_observer *);
bool live_wifi_observer_attach(live_wifi_observer *observer, cp_broker *broker, uint32_t local_id);
int live_wifi_subscription_step(live_wifi_observer *, uint64_t, unsigned);
bool live_wifi_observer_event(live_wifi_observer *observer);
void live_wifi_observer_close(live_wifi_observer *observer);
#endif
