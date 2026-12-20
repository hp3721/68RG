/* Only event types and outcomes cross the observer boundary. */
#ifndef GR86_SC_OBSERVE_H
#define GR86_SC_OBSERVE_H
#include <stdint.h>
#define SC_EVENTS_FILE "/dev/shmem/gr86_sc_events"
#define STC_EVENTS_FILE "/dev/shmem/gr86_stc_events"
enum stc_event_type {
    STC_INIT, STC_PDM, STC_INITIALIZE, STC_SET, STC_START,
    STC_CAN, STC_METER, STC_LOOP_IN, STC_LOOP_OUT,
    STC_CAN_W, STC_CAN_R, STC_CAN_MASK, STC_CAN_REGISTER,
    STC_CAN_SETUP, STC_CAN_START,
    STC_BOARD_SCOPE, STC_BOARD_EMPTY, STC_BOARD_INITIAL, STC_BOARD_READBACK, STC_END
};
enum sc_event_type {
    SC_INIT, SC_LOCAL_REGISTRATION, SC_ACCEPT_ENTER, SC_ACCEPT,
    SC_WAKE_POST, SC_REQUEST_POST, SC_OTHER_POST, SC_WAIT_ENTER,
    SC_WAKE_READ, SC_REQUEST_READ, SC_OTHER_READ, SC_FACTOR, SC_DEFAULTS,
    SC_SEND_NINE, SC_SEND_OTHER, SC_DEFAULTS_ENTER, SC_END
};
struct sc_event {
    uint32_t ms;
    int32_t type, result, error;
};
#endif
