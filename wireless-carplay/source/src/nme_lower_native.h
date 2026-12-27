#ifndef NME_LOWER_NATIVE_H
#define NME_LOWER_NATIVE_H
#include <stdint.h>
#include <stdbool.h>
enum nme_lower_kind {
    LOWER_SUB_REQ,
    LOWER_SUB_DONE,
    LOWER_RELEASE_REQ,
    LOWER_RELEASE_DONE,
    LOWER_BEACON_START_REQ,
    LOWER_BEACON_START_DONE,
    LOWER_BEACON_STOP_REQ,
    LOWER_BEACON_STOP_DONE
};
struct nme_lower_fact {
    uint64_t lifetime, generation;
    enum nme_lower_kind kind;
    uint16_t status;
    uint8_t handle;
};
/* Resolve/retain forwarding originals and check optional observer metadata.
 * Host qualification must check this BEFORE freeze/disconnect/StaOff. False
 * disables AP observation, not stock calls. No binding or ownership is granted.
 * Missing/unretainable originals remain unsupported preloads, not fallback. */
bool nme_lower_available(void);
/* Sticky pre-bind AP/P2P traffic veto; not hardware or queue-idle proof. */
bool nme_lower_first_ap_unused(void);
bool nme_lower_can_reuse(void);
/* One binding per process, before authorized START. All calls on the original
 * CSR segment. Wake must only schedule later owner dispatch, never reenter it.
 * Binding is host authority, not inferred from traffic or a delivery guarantee. */
/* Probe is stateless. The bound status is scheduler-thread only. */
const char *nme_lower_reference_probe(void);
const char *nme_lower_reference_status(void);
bool nme_lower_reference_ready(void);
bool nme_lower_bind(uint16_t owner, uint64_t lifetime, uint64_t generation, uint16_t tag,
                    uint16_t interface_id, const uint8_t ap_mac[6], void (*wake)(void *),
                    void *context);
int nme_lower_take(struct nme_lower_fact *); /* -1 sticky fault, 0 empty, 1 fact */
/* Bounded, best-effort scalar event labels with monotonic observation time.
 * No packet data, credentials, SSIDs or client MAC/IP identity. */
struct nme_trace {
    const char *event;
    uint64_t obs_us;
    unsigned seq, value, aux;
    uint32_t host_tag;
    uint16_t rx_result;
    uint8_t peer, phone; /* ordinal, then 0=unknown 1=match 2=different */
    bool has_host_tag, has_rx_result;
};
bool nme_lower_trace_take(struct nme_trace *out);
void nme_lower_trace_stats(unsigned *total, unsigned *dropped);
const char *nme_lower_fault_reason(void);
struct nme_lower_ap_metadata {
    uint64_t lifetime, generation;
    uint16_t interface_id; /* CSR interface, NOT Linux ifindex */
    uint8_t ssid_length;
    char ssid[32];
};
/* After original NME handler published successful START_CFM, plus observed
 * successful MA/beacon completions; host still requires owner AP_ACTIVE.
 * No channel is present in START_CFM; do not substitute a requested channel. */
bool nme_lower_ap_metadata(uint64_t lifetime, uint64_t generation, struct nme_lower_ap_metadata *);
/* Only after the owner's complete retirement barrier; never permits rebinding. */
bool nme_lower_retire(uint64_t lifetime, uint64_t generation, bool never_sent);
/* One-way retirement latch after NME confirms AP never started or AP_STOP_CFM(0)
 * succeeded despite lower-observer mismatch; permanently blocks rebinding. */
/* No forced retirement: confirmed lower success is required. */
#endif
