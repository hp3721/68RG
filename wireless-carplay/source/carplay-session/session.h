/* Bluetooth-first CarPlay setup policy. No platform ABI or network secrets.
 * Reference: https://developer.apple.com/videos/play/wwdc2017/717/
 *
 * Use one zero-initialized coordinator per head unit. Serialize all calls
 * and action dispatch with the wired session arbiter. Preserve the original
 * token on every callback. Drain callbacks before destroying the coordinator.
 * Peer is a nonzero handle to a trusted transport-identifier mapping, never
 * a display name. The adapter must resolve Bonjour identities independently.
 */
#ifndef GR86_CARPLAY_SESSION_H
#define GR86_CARPLAY_SESSION_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    unsigned char opaque[32];
} cp_session;
#define CP_SESSION_INIT {{0}}

typedef enum {
    CP_IDLE,
    CP_WAITING,
    CP_REPLY_PENDING,
    CP_DISCOVERING,
    CP_CONNECTING,
    CP_ACTIVE
} cp_phase;

typedef enum {
    CP_NATIVE_APPROVED,
    CP_PHONE_ENABLED,
    CP_AP_READY,
    CP_WIFI_REQUEST,
    CP_REPLY_SENT,
    CP_BONJOUR_FOUND,
    CP_SESSION_STARTED,
    CP_DISABLE_BT,
    CP_DENIED,
    CP_FAILED,
    CP_ENDED,
    CP_WIRED_WON
} cp_event;

typedef enum {
    CP_NONE,
    CP_REPLY_WIFI,
    CP_WATCH_DISCOVERY,
    CP_WATCH_CONNECTION,
    CP_DROP_PEER_BT,
    CP_RELEASE
} cp_action;

/* Begin after successful Bluetooth pairing and iAP2 identification.
 * Returns zero if unavailable. The adapter supplies a fresh wired status
 * and starts the AP readiness check and native confirmation separately. */
uint64_t cp_begin(cp_session *s, uint64_t peer, bool wired_active);
cp_phase cp_state(const cp_session *s);
bool cp_discovering_for(const cp_session *s, uint64_t token, uint64_t peer);
bool cp_connecting_for(const cp_session *s, uint64_t token, uint64_t peer);
bool cp_active_for(const cp_session *s, uint64_t token, uint64_t peer);
bool cp_waiting_for(const cp_session *s, uint64_t token, uint64_t peer);

/* CP_REPLY_WIFI queues a possible response. Claim it immediately before
 * dispatch on the authenticated iAP2 channel, on the same serialized thread.
 * Confirm its success with CP_REPLY_SENT. CP_WIRED_WON means an actual wired
 * session acquired ownership during setup, not just a cable insertion.
 * On any action failure or AP loss send CP_FAILED. CP_RELEASE cancels only
 * this attempt's wireless resources. CP_DROP_PEER_BT is for this phone only.
 * The two CP_WATCH actions arm observation and timeouts only. The factory
 * device adapter already browses and initiates the controller connection.
 * The adapter also enforces the radio coexistence policy for the AP band. */
cp_action cp_handle(cp_session *s, uint64_t token, uint64_t peer, cp_event event);

/* Returns true once per eligible attempt. Drop stale or duplicate work.
 * A dispatch failure after a successful claim requires CP_FAILED. */
bool cp_reply_claimed_for(const cp_session *s, uint64_t token, uint64_t peer);
bool cp_claim_reply(cp_session *s, uint64_t token, uint64_t peer);

/* The adapter owns timers. A delayed timeout cannot cancel a later phase. */
cp_action cp_timeout(cp_session *s, uint64_t token, cp_phase expected);
#endif
