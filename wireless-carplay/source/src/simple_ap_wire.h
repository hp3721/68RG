#ifndef GR86_SIMPLE_AP_WIRE_H
#define GR86_SIMPLE_AP_WIRE_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Simplified CSR6030 NME Legacy AP (Secondary VIF) + Wireless CarPlay IPC contracts.
 *
 * 1. Bridge socket (\0gr86.simple-ap-bridge.v1, SOCK_SEQPACKET, v2):
 *    Root gr86-ap-owner <-> proc_tel libcsr-nme-bridge.so (UID 7000).
 * 2. Operator CLI socket (\0gr86.simple-ap-ctl.v1, SOCK_SEQPACKET, v2):
 *    Root gr86-ap-ctl <-> root gr86-ap-owner.
 * 3. Receiver AP-interface attestation socket (\0gr86.simple-ap-iface.v1, SOCK_SEQPACKET):
 *    carplayd libgr86-carplay-receiver-owner.so.1 -> root gr86-ap-owner.
 *    Attests exact active secondary AP {generation, ifindex, ifname, ap_tag, ap_mac}.
 * 4. Existing CarPlay sockets (preserved byte-for-byte for compatibility with
 *    gr86-carplay-owner, libgr86-carplay-player-physical.so.1, and
 *    libgr86-receiver-media.so):
 *    - \0gr86.a14.ap-ready.v1      (SOCK_STREAM readiness marker)
 *    - \0gr86.ap-selected.v1       (SOCK_SEQPACKET selected iAP2 phone lease)
 *    - \0gr86.a14.ap-owner.v1      (SOCK_STREAM 5703 credential claim)
 *    - \0gr86-native-ap-media-v1   (SOCK_SEQPACKET carplayd projection lease)
 */

#define SIMPLE_BRIDGE_SOCKET "gr86.simple-ap-bridge.v1"
#define SIMPLE_BRIDGE_MAGIC 0x47383642u /* "G86B" */
#include "ap_elements.h"
#define SIMPLE_BRIDGE_VER 3u

#define SIMPLE_CTL_SOCKET "gr86.simple-ap-ctl.v1"
#define SIMPLE_CTL_MAGIC 0x47383643u /* "G86C" */
#define SIMPLE_CTL_VER 2u

#define SIMPLE_IFACE_SOCKET "gr86.simple-ap-iface.v1"
#define SIMPLE_IFACE_MAGIC 0x47383649u /* "G86I" */
#define SIMPLE_IFACE_VER 1u

/* Existing CarPlay socket names & wire constants (matched to payload ELFs) */
#define CP_CREDENTIAL_SOCKET "gr86.a14.ap-owner.v1"
#define CP_AP_READY_SOCKET "gr86.a14.ap-ready.v1"
#define GR86_AP_SELECTION_SOCKET "gr86.ap-selected.v1"
#define GR86_MEDIA_SOCKET "gr86-native-ap-media-v1"

#define GR86_AP_SELECTION_MAGIC 0x47525345u
#define CP_CREDENTIAL_MAGIC "G86W"
#define GR86_MEDIA_MAGIC 0x474d4c31u /* Matches libgr86-receiver-media.so */

enum {
    CP_CREDENTIAL_REQUEST_BYTES = 34,
    CP_CREDENTIAL_RESPONSE_BYTES = 46,
    CP_CREDENTIAL_ACK_BYTES = 27,
    CP_CREDENTIAL_RESPONSE_MAX = 46 + 32 + 63
};

/* Matches receiver_lifetime.h / media_lease_wire.h in libgr86-receiver-media.so */
enum {
    GR86_RECEIVER_CREATE = 0,
    GR86_RECEIVER_START = 1,
    GR86_RECEIVER_FINALIZED = 2,
    GR86_RECEIVER_LOST = 3,
    GR86_MEDIA_LIMIT = 32
};

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t command;
    uint32_t local_id;
    uint8_t remote[6];
    uint8_t reserved[2];
    uint64_t link_serial;
    uint8_t local_bt[6];
} gr86_ap_selection_msg;

typedef struct {
    uint32_t magic;
    uint32_t command;
    uint32_t ifindex;
    uint32_t reserved;
    uint64_t lifetime;
} gr86_media_msg;

_Static_assert(sizeof(gr86_media_msg) == 24, "gr86_media_msg must match media_lease_wire.h");

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t active;
    uint64_t generation;
    uint32_t ifindex;
    uint16_t ap_tag;
    uint8_t ap_mac[6];
    uint8_t reserved[4];
    char ifname[16];
} simple_iface_attest_rep;

_Static_assert(sizeof(simple_iface_attest_rep) == 48, "simple_iface_attest_rep ABI");

/* Bridge commands (gr86-ap-owner -> libcsr-nme-bridge.so) */
enum simple_bridge_op { BRIDGE_OP_STATUS = 1, BRIDGE_OP_START = 2, BRIDGE_OP_STOP = 3 };

/* Bridge state machine phases inside proc_tel */
enum simple_bridge_phase {
    BRIDGE_PHASE_UNINIT = 0,
    BRIDGE_PHASE_IDLE = 1,
    BRIDGE_PHASE_WAIT_ROUTER = 2,
    BRIDGE_PHASE_STOP_SCAN = 3,
    BRIDGE_PHASE_DISCONNECT = 4,
    BRIDGE_PHASE_STA_OFF = 5,
    BRIDGE_PHASE_VIF_ADDING = 6,
    BRIDGE_PHASE_AP_STARTING = 7,
    BRIDGE_PHASE_AP_READY = 8,
    BRIDGE_PHASE_AP_STOPPING = 9,
    BRIDGE_PHASE_VIF_DELETING = 10,
    BRIDGE_PHASE_STA_ON = 11,
    BRIDGE_PHASE_ERROR = 12
};

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t op;
    uint64_t generation;
    uint8_t channel;      /* 0 = auto, 1..13 (2.4G), 36..165 (5G) */
    uint8_t max_clients;  /* 1..8 */
    uint8_t force_sta_on; /* 1 = always restore StaOn on stop */
    uint8_t reserved;
    char ssid[33];
    char passphrase[64];
    struct ap_radio_ids ids;
} simple_bridge_req;

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t accepted;
    uint32_t phase; /* enum simple_bridge_phase */
    uint64_t generation;
    uint32_t wcm_mode;     /* 1=RouterOff, 2=StaOff, 3=StaIdle, 4=StaAssoc */
    uint32_t wcm_basic;    /* 0x400, 0xa00, 0xc00, 0xf00, ... */
    uint32_t wcm_periodic; /* 0=none, nonzero=periodic scan active */
    uint32_t prior_mode;   /* WCM mode before AP session started */
    uint16_t csr_status;   /* Last CSR_WIFI_NME_AP_*_CFM status (0=OK) */
    uint16_t sme_status;   /* Last CSR_WIFI_SME_INTERFACE_*_CFM status (0=OK) */
    uint16_t ap_queue;     /* Registered CSR task queue ID */
    uint16_t ap_tag;       /* Active secondary VIF tag (e.g. 2; 0xffff when none) */
    uint8_t ap_mac[6];     /* Secondary VIF locally-administered MAC */
    uint8_t vif_added;     /* 1 while secondary VIF exists in SME/Router */
    uint8_t nme_vif_ready; /* 1 once NME InterfaceCfgGet confirms ap_tag + ap_mac */
    uint32_t mib_errors;   /* Last NME AP start MIB error count */
    uint8_t scheduler_ready;
    uint8_t wcm_ctl_ready;
    uint8_t wifia_ready;
    uint8_t wificm_ready;
    uint8_t requested_channel;
    uint8_t effective_channel; /* Requested channel or 0 after fallback */
    uint8_t channel_fallback;  /* 1 if retried with auto channel */
    uint8_t ap_freeze_active;
    uint8_t vif_tainted; /* 1 if AP stop or VIF delete timed out/failed */
    uint8_t can_start;   /* Admission, formerly padding */
    uint8_t reuse_blocked;
    uint8_t reserved_pad[1];
    uint32_t sessions_completed;
    char ssid[33];
    char detail[96];
} simple_bridge_rep;

/* Operator CLI commands (gr86-ap-ctl -> gr86-ap-owner) */
enum simple_ctl_op { CTL_OP_STATUS = 1, CTL_OP_START = 2, CTL_OP_STOP = 3 };

enum simple_owner_mode {
    OWNER_MODE_IDLE = 0,
    OWNER_MODE_CARPLAY = 1,
    OWNER_MODE_MANUAL_CLI = 2,
    OWNER_MODE_STOPPING = 3
};

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t op;
    uint8_t channel;     /* 0 = use policy / auto */
    uint8_t max_clients; /* 0 = use policy (default 2) */
    uint16_t reserved;
    uint32_t timeout_sec; /* Watchdog auto-stop for CLI testing (0 = none) */
    char ssid[33];        /* Empty = auto/policy */
    char passphrase[64];  /* Empty = auto-generate 20-char WPA2 key */
} simple_ctl_req;

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t ok;
    uint32_t owner_mode; /* enum simple_owner_mode */
    uint64_t generation;
    /* Active secondary AP Linux netdev state */
    char ap_ifname[16];
    uint16_t ap_tag;
    uint8_t ap_mac[6];
    uint32_t ifindex;
    uint8_t if_up;
    uint8_t if_master;
    uint8_t live_channel;
    uint8_t ipv4_ready;
    /* Primary station (tag 0 eth_wifi) Linux netdev summary */
    uint32_t sta_ifindex;
    uint8_t sta_up;
    uint8_t sta_has_ipv4;
    uint8_t reserved_sta[2];
    uint32_t dhcpd_pid;
    uint32_t watchdog_remaining_sec;
    uint8_t bridge_connected;
    uint8_t carplay_ready_listening;
    uint8_t media_active;
    uint8_t reserved;
    char active_ssid[33];
    char active_passphrase[64]; /* Returned ONLY to root CTL_OP_START/STATUS */
    char owner_detail[96];
    simple_bridge_rep bridge;
} simple_ctl_rep;

static inline const char *simple_bridge_phase_name(uint32_t phase)
{
    switch (phase) {
        case BRIDGE_PHASE_UNINIT:
            return "UNINIT";
        case BRIDGE_PHASE_IDLE:
            return "IDLE";
        case BRIDGE_PHASE_WAIT_ROUTER:
            return "WAIT_ROUTER";
        case BRIDGE_PHASE_STOP_SCAN:
            return "STOP_SCAN";
        case BRIDGE_PHASE_DISCONNECT:
            return "DISCONNECT";
        case BRIDGE_PHASE_STA_OFF:
            return "STA_OFF";
        case BRIDGE_PHASE_VIF_ADDING:
            return "VIF_ADDING";
        case BRIDGE_PHASE_AP_STARTING:
            return "AP_STARTING";
        case BRIDGE_PHASE_AP_READY:
            return "AP_READY";
        case BRIDGE_PHASE_AP_STOPPING:
            return "AP_STOPPING";
        case BRIDGE_PHASE_VIF_DELETING:
            return "VIF_DELETING";
        case BRIDGE_PHASE_STA_ON:
            return "STA_ON";
        case BRIDGE_PHASE_ERROR:
            return "ERROR";
        default:
            return "UNKNOWN";
    }
}

static inline const char *simple_owner_mode_name(uint32_t mode)
{
    switch (mode) {
        case OWNER_MODE_IDLE:
            return "IDLE";
        case OWNER_MODE_CARPLAY:
            return "CARPLAY";
        case OWNER_MODE_MANUAL_CLI:
            return "MANUAL_CLI";
        case OWNER_MODE_STOPPING:
            return "STOPPING";
        default:
            return "UNKNOWN";
    }
}

#endif /* GR86_SIMPLE_AP_WIRE_H */
