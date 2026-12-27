/*
 * libcsr-nme-bridge.so - CSR6030 Secondary-VIF NME Legacy AP Bridge for proc_tel
 *
 * Pure C11 serialized Station (tag 0) <-> Secondary-VIF Legacy AP controller:
 *  - Leaves primary station interface tag 0 (eth_wifi, globally-administered MAC)
 *    completely untouched for station operations.
 *  - After settling tag 0 into StaOff (mode 2 / 0xa00), dynamically allocates the
 *    stock secondary virtual interface via CsrWifiSmeInterfaceAddReq(automatic address),
 *    letting SME generate the locally-administered MAC required by PSID 0x8042 (role 1).
 *  - Explicitly verifies NME registration readiness via CsrWifiNmeInterfaceCfgGet on
 *    the CSR Synergy thread before sending CsrWifiNmeApStartReq(ap_tag).
 *  - On retirement, requires CsrWifiNmeApStopCfm(ap_tag) followed by
 *    CsrWifiSmeInterfaceDelReq(ap_tag) -> DelCfm(status=0) and NME removal before
 *    restoring the prior radio mode, preventing unretired VIF collisions on late/missing replies.
 */
#define _GNU_SOURCE
#include "nme_lower_native.h"
#include "simple_ap_wire.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* CSR Synergy symbols exported by libwcm.so */
extern uint16_t CSR_WIFI_NME_IFACEQUEUE;
extern uint16_t CSR_WIFI_SME_IFACEQUEUE;
extern void CsrSchedRegisterTask(uint16_t *queue, void (*init_fn)(void **),
                                 void (*deinit_fn)(void **), void (*handler_fn)(void **),
                                 const char *name, void *scheduler, uint16_t stack_size);
extern uint16_t CsrSchedTaskQueueGet(void);
extern void CsrSchedMessagePut(uint16_t queue, uint16_t family, void *msg);
extern uint8_t CsrSchedMessageGet(uint16_t *family, void **msg);
extern void *CsrPmemAlloc(size_t size);
extern void CsrPmemFree(void *ptr);
extern uint16_t CsrSchedBgintReg(void (*cb)(void *), void *ctx, const char *name);
extern void CsrSchedBgintSet(uint16_t handle);
extern void CsrSchedBgintUnreg(uint16_t handle);
extern unsigned CsrWifiMibEncodeUint(void *mib, uint16_t psid, uint32_t val, uint16_t idx);
extern unsigned CsrWifiMibEncodeBool(void *mib, uint16_t psid, uint8_t val, uint16_t idx);
extern unsigned CsrWifiMibEncodeOctet(void *mib, uint16_t psid, uint16_t len, const void *val,
                                      uint16_t idx);
extern void CsrWifiNmeApFreeUpstreamMessageContents(uint16_t family, void *msg);
extern void CsrWifiSmeFreeUpstreamMessageContents(uint16_t family, void *msg);
extern void *CsrWifiNmeInterfaceCfgGet(void *nme_fsm_ctx, uint16_t tag);

/* Exact CSR6030 SME (0x0404) & NME AP (0x0426) wire structures (libwcm.so 7.1.12) */
enum {
    SME_FAMILY = 0x0404,
    SME_INTERFACE_ADD_REQ = 0x0015,
    SME_INTERFACE_DEL_REQ = 0x0016,
    SME_INTERFACE_ADD_CFM = 0x8025,
    SME_INTERFACE_DEL_CFM = 0x8027,

    NME_AP_FAMILY = 0x0426,
    NME_AP_START_REQ = 0x0001,
    NME_AP_STOP_REQ = 0x0002,
    NME_AP_START_CFM = 0x8001,
    NME_AP_STOP_CFM = 0x8002,

    BRIDGE_CMD_FAMILY = 0x7001,
    AP_TYPE_LEGACY = 0,
    AP_AUTH_PERSONAL = 1,
    AP_SUPP_WPA2_PSK = 2,
    AP_CRED_PASSPHRASE = 1,
    AP_CIPHER_CCMP = 0x0108,
    MIB_RSN_CAPABILITIES = 0x8025,
    MIB_BEACON_CHANNEL = 0x803a,
    MIB_WPS_ENABLE = 0x809d,
    MIB_WMM_ENABLED = 0x80a3,
    MIB_AP_DTIM_PERIOD = 0x80a5,
    MIB_MAX_CONNS = 0x80ad,
    MIB_AP_AC_CWMIN = 0x80b3,
    MIB_AP_AC_CWMAX = 0x80b4,
    MIB_AP_AC_AIFS = 0x80b5,
    MIB_AP_AC_TXOP = 0x80b6,
    MIB_AP_AC_ACM = 0x80b7,
    MIB_BC_AC_CWMIN = 0x80b8,
    MIB_BC_AC_CWMAX = 0x80b9,
    MIB_BC_AC_AIFS = 0x80ba,
    MIB_BC_AC_TXOP = 0x80bb,
    MIB_BC_AC_ACM = 0x80bc,

    NME_CFG_OFF_TAG = 0x18,
    NME_CFG_OFF_ROLE = 0x1a,
    NME_CFG_OFF_MAC = 0xa8,
    NME_ROLE_IDLE = 0xff,
    NME_VERIFY_MAX_TICKS = 16
};

struct csr_event {
    uint16_t type, family, dst, src;
    void *next;
};

struct csr_mib {
    uint32_t length;
    void *data;
};

struct csr_sme_iface_add_req {
    struct csr_event header;
    uint8_t address[6];
    uint8_t pad[2];
};

struct csr_sme_iface_del_req {
    struct csr_event header;
    uint16_t tag;
    uint8_t pad[6];
};

struct csr_nme_ap_start_req {
    struct csr_event header;
    uint16_t tag;
    uint8_t type, hidden, ssid[32], ssid_len, pad[3];
    uint8_t auth, reserved[7], support, credential, pad2[6];
    uint16_t cipher;
    uint8_t pad3[6];
    char *passphrase;
    uint8_t unused_auth[32], access_type, mac_count;
    void *mac_list;
    struct csr_mib values;
};

struct csr_nme_ap_stop_req {
    struct csr_event header;
    uint16_t tag;
};

_Static_assert(sizeof(struct csr_event) == 16 && sizeof(struct csr_sme_iface_add_req) == 0x18 &&
                   offsetof(struct csr_sme_iface_add_req, address) == 0x10 &&
                   sizeof(struct csr_sme_iface_del_req) == 0x18 &&
                   offsetof(struct csr_sme_iface_del_req, tag) == 0x10 &&
                   sizeof(struct csr_nme_ap_start_req) == 0x98 &&
                   sizeof(struct csr_nme_ap_stop_req) == 0x18 &&
                   offsetof(struct csr_nme_ap_start_req, auth) == 0x38 &&
                   offsetof(struct csr_nme_ap_start_req, support) == 0x40 &&
                   offsetof(struct csr_nme_ap_start_req, cipher) == 0x48 &&
                   offsetof(struct csr_nme_ap_start_req, passphrase) == 0x50 &&
                   offsetof(struct csr_nme_ap_start_req, values) == 0x88,
               "CSR6030 SME/NME x86_64 ABI mismatch");

enum csr_task_cmd_op {
    CSR_CMD_NONE = 0,
    CSR_CMD_VIF_ADD = 1,
    CSR_CMD_VERIFY_NME_ADD = 2,
    CSR_CMD_AP_START = 3,
    CSR_CMD_AP_STOP = 4,
    CSR_CMD_VIF_DEL = 5,
    CSR_CMD_VERIFY_NME_DEL = 6,
    CSR_CMD_LOWER = 7
};

enum csr_inflight_kind {
    CSR_INFLIGHT_NONE = 0,
    CSR_INFLIGHT_VIF_ADD = 1,
    CSR_INFLIGHT_NME_WAIT = 2,
    CSR_INFLIGHT_AP_START = 3,
    CSR_INFLIGHT_AP_STOP = 4,
    CSR_INFLIGHT_VIF_DEL = 5
};

struct csr_task_cmd {
    uint32_t op;
    uint64_t generation;
    uint16_t tag;
    uint16_t verify_attempt;
    uint8_t channel;
    uint8_t max_clients;
    char ssid[33];
    char passphrase[64];
};

enum wifia_cmd_kind {
    WIFIA_CMD_NONE = 0,
    WIFIA_CMD_SWITCH_STA = 1,       /* Router Power ON -> mode 2 / 0xa00 */
    WIFIA_CMD_PASSIVE_SCAN_OFF = 2, /* Stop periodic scan -> periodic 0 */
    WIFIA_CMD_AP_CON_CANCEL = 3,    /* Cancel in-flight station connect */
    WIFIA_CMD_AP_DISCONNECT = 4,    /* Disconnect station -> mode 3 / 0xc00 */
    WIFIA_CMD_STA_OFF = 5,          /* mode 3 -> mode 2 / 0xa00 */
    WIFIA_CMD_STA_ON = 6,           /* mode 2 -> mode 3 / 0xc00 */
    WIFIA_CMD_SWITCH_OFF = 7        /* mode 2 -> mode 1 / 0x400 */
};

#include "ap_ac.h"
/* Resolved stock function pointers */
static pthread_once_t g_resolve_once = PTHREAD_ONCE_INIT;
static void (*orig_CsrSchedTaskInit)(void *);
static void *(*orig_CsrWifiNmeFsmInit)(void *, void *);
static void (*orig_CsrWifiNmeFsmDeinit)(void *);
static void (*orig_WCM_WIFI_CTL_Init)(void **);
static void (*orig_WCM_WIFI_CTL_Deinit)(void **);
static uint32_t (*orig_WIFIA_ChkTimer)(uint32_t *);
static void (*orig_WIFICM_MainTask)(void);
static int (*orig_WIFICM_ChkTimer)(unsigned *);
static void (*orig_WIFICM_PassiveScan_Interval)(void);
static unsigned long (*orig_WCCM_ApAutoConnect)(unsigned, void *, unsigned *);
static unsigned long (*orig_WCCM_ConnectAP)(unsigned, void *, void *, unsigned *);
static unsigned long (*orig_WCCM_ActiveScan)(unsigned, void *, unsigned *);
static unsigned long (*orig_WCCM_PassiveScan)(unsigned, unsigned, void *, unsigned *);
static void (*fn_WIFIA_GetInitFlg)(uint32_t *);
static void *(*fn_WIFIA_Que_front)(void);
static unsigned long (*fn_Wifia_Clnt_SendCmd)(unsigned, const void *, unsigned, unsigned *);
static const uint32_t *(*fn_wifia_getClntHandleInfo)(void);
static int (*fn_WDMS_WiFiDisconnectAP_Req)(unsigned);
static int (*fn_WDMS_WiFiPassiveScan_Req)(unsigned);
static int (*fn_WCP_syc_setflg)(uint32_t, uint32_t);

/* Shared bridge state */
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_bool g_freeze_station;
static _Thread_local bool g_internal_station_call;

static uint16_t g_ap_queue = UINT16_MAX;
static uint16_t g_bgint_handle = UINT16_MAX;
static bool g_scheduler_ready;
static void *g_nme_fsm_ctx; /* Owned and dereferenced solely on CSR Synergy thread */
static void *g_wcm_ctl_ctx;
static bool g_wifia_seen;
static bool g_wificm_seen;
static pthread_t g_wificm_thread;

static enum simple_bridge_phase g_phase = BRIDGE_PHASE_UNINIT;
static uint64_t g_generation;
static uint32_t g_prior_mode;
static uint8_t g_req_channel;
static uint8_t g_eff_channel;
static uint8_t g_channel_fallback;
static uint8_t g_max_clients = 2;
static uint8_t g_force_sta_on;
static char g_ssid[33];
static char g_passphrase[64];

static bool g_stop_requested;
static bool g_nme_ap_live;
static bool g_vif_added;
static bool g_nme_vif_ready;
static bool g_vif_tainted;
static bool g_rearm_blocked, g_deleted_confirmed;
static bool g_aborting_to_error;
static char g_abort_error_detail[96];
static uint16_t g_ap_tag = UINT16_MAX;
static uint8_t g_ap_mac[6];
extern struct ap_radio_ids g_radio_ids;
static enum csr_inflight_kind g_csr_inflight = CSR_INFLIGHT_NONE;
static uint16_t g_last_csr_status;
static uint16_t g_last_sme_status;
static uint32_t g_last_mib_errors;
static uint32_t g_sessions_completed;
static uint64_t g_phase_entered_ms;
static uint64_t g_last_action_ms;
static unsigned g_action_attempts;
static char g_detail[96] = "waiting_for_csr_init";

/* Cross-thread work mailboxes */
static enum wifia_cmd_kind g_pending_wifia_cmd;
static bool g_pending_wificm_kick;
static struct csr_task_cmd g_pending_csr_cmd;

static pthread_once_t g_server_once = PTHREAD_ONCE_INIT;

static void secure_wipe(void *p, size_t n)
{
    volatile unsigned char *b = (volatile unsigned char *)p;
    while (n--)
        *b++ = 0;
}

static uint64_t mono_ms(void)
{
    struct timespec ts = {0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000u);
}

/* Written by the bridge worker. No Bluetooth callback does file I/O.
 * Keep only the bounded, redacted transport timeline in this file. */
static void pairing_log(const char *base, const char *line, size_t size)
{
    static bool started;
    char path[512];
    int n = snprintf(path, sizeof path, "%s.pairing", base);
    if (n <= 0 || (size_t)n >= sizeof path)
        return;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0)
        return;
    struct stat st;
    if (!syscall(SYS_fstat, fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
        st.st_uid == geteuid() && !(st.st_mode & 0077)) {
        if (!started && ftruncate(fd, 0) == 0) {
            started = true;
            st.st_size = 0;
        }
        /* Retain the beginning of the first pairing even under log flood. */
        if (started && st.st_size >= 0 && (uint64_t)st.st_size + size <= 65536) {
            ssize_t bytes = write(fd, line, size);
            (void)bytes;
        }
    }
    close(fd);
}
static void bridge_log(const char *fmt, ...)
{
    const char *log_path = "/data/tel/gr86-carplay-bridge.log";
    int fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    off_t sz = fd < 0 ? -1 : lseek(fd, 0, SEEK_END);
    if (sz > 65536) {
        if (ftruncate(fd, 0) < 0) { /* best-effort log cap */
        }
    }
    char line[256];
    uint64_t ms = mono_ms();
    int prefix = snprintf(line, sizeof line, "[%llu.%03llu] ", (unsigned long long)(ms / 1000u),
                          (unsigned long long)(ms % 1000u));
    if (prefix > 0 && (size_t)prefix < sizeof line) {
        va_list ap;
        va_start(ap, fmt);
        int body = vsnprintf(line + prefix, sizeof line - (size_t)prefix, fmt, ap);
        va_end(ap);
        if (body > 0) {
            size_t total = (size_t)prefix + (size_t)body;
            if (total >= sizeof line)
                total = sizeof line - 1;
            if (line[total - 1] != '\n' && total + 1 < sizeof line)
                line[total++] = '\n';
            static const char *const pairing_events[] = {"identity ", "retry ", "decision ",
                                                         "intent ",   "queue ", "plan ",
                                                         "request ",  "BT ",    "identification "};
            for (size_t i = 0; i < sizeof pairing_events / sizeof pairing_events[0]; ++i) {
                const char *prefix = pairing_events[i];
                if (!strncmp(fmt, prefix, strlen(prefix))) {
                    pairing_log(log_path, line, total);
                    break;
                }
            }
            ssize_t ignored = fd < 0 ? -1 : write(fd, line, total);
            (void)ignored;
        }
    }
    if (fd >= 0)
        close(fd);
}

static void set_detail_locked(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_detail, sizeof g_detail, fmt, ap);
    va_end(ap);
}

static void set_phase_locked(enum simple_bridge_phase next, const char *why)
{
    if (g_phase != next) {
        bridge_log("phase %s -> %s (gen=%llu tag=%u %s)", simple_bridge_phase_name(g_phase),
                   simple_bridge_phase_name(next), (unsigned long long)g_generation,
                   (unsigned)g_ap_tag, why ? why : "");
    }
    /* A queued action belongs to the phase that requested it. In
     * particular never power on after a cancelled router startup. */
    if (next != g_phase)
        g_pending_wifia_cmd = WIFIA_CMD_NONE;
    g_phase = next;
    g_phase_entered_ms = mono_ms();
    g_last_action_ms = 0;
    g_action_attempts = 0;
    if (why && *why)
        set_detail_locked("%s", why);
}

static void begin_abort_to_error_locked(const char *err_detail)
{
    g_aborting_to_error = true;
    g_stop_requested = true;
    snprintf(g_abort_error_detail, sizeof g_abort_error_detail, "%s",
             (err_detail && *err_detail) ? err_detail : "ap_bringup_failed");
    if (g_nme_ap_live) {
        set_phase_locked(BRIDGE_PHASE_AP_STOPPING, g_abort_error_detail);
    } else if (g_vif_added) {
        set_phase_locked(BRIDGE_PHASE_VIF_DELETING, g_abort_error_detail);
    } else {
        set_phase_locked(BRIDGE_PHASE_STA_ON, g_abort_error_detail);
    }
}

static void resolve_symbols(void);
#include "ap_channel.inc"
#include "carplay_eir.inc"
#include "iap_transport_trace.inc"
#include "carplay_profiles.inc"
#include "carplay_admission.inc"

static void resolve_symbols(void)
{
    resolve_iap_trace();
    cp_resolve();
    cp_admission_resolve();
    channel_resolve();
    stock_eir_write = dlsym(RTLD_NEXT, "dm_hci_write_extended_inquiry_response_data");
    orig_CsrSchedTaskInit = dlsym(RTLD_NEXT, "CsrSchedTaskInit");
    orig_CsrWifiNmeFsmInit = dlsym(RTLD_NEXT, "CsrWifiNmeFsmInit");
    orig_CsrWifiNmeFsmDeinit = dlsym(RTLD_NEXT, "CsrWifiNmeFsmDeinit");
    orig_WCM_WIFI_CTL_Init = dlsym(RTLD_NEXT, "WCM_WIFI_CTL_Init");
    orig_WCM_WIFI_CTL_Deinit = dlsym(RTLD_NEXT, "WCM_WIFI_CTL_Deinit");
    orig_WIFIA_ChkTimer = dlsym(RTLD_NEXT, "WIFIA_ChkTimer");
    orig_WIFICM_MainTask = dlsym(RTLD_NEXT, "WIFICM_MainTask");
    orig_WIFICM_ChkTimer = dlsym(RTLD_NEXT, "WIFICM_ChkTimer");
    orig_WIFICM_PassiveScan_Interval = dlsym(RTLD_NEXT, "WIFICM_PassiveScan_Interval");
    orig_WCCM_ApAutoConnect = dlsym(RTLD_NEXT, "WCCM_WiFiCM_ApAutoConnect_Req");
    orig_WCCM_ConnectAP = dlsym(RTLD_NEXT, "WCCM_WiFiCM_ConnectAP_Req");
    orig_WCCM_ActiveScan = dlsym(RTLD_NEXT, "WCCM_WiFiCM_ActiveScan_Req");
    orig_WCCM_PassiveScan = dlsym(RTLD_NEXT, "WCCM_WiFiCM_PassiveScan_Req");

    fn_WIFIA_GetInitFlg = dlsym(RTLD_DEFAULT, "WIFIA_GetInitFlg");
    fn_WIFIA_Que_front = dlsym(RTLD_DEFAULT, "WIFIA_Que_front");
    fn_Wifia_Clnt_SendCmd = dlsym(RTLD_DEFAULT, "Wifia_Clnt_SendCmd");
    fn_wifia_getClntHandleInfo = dlsym(RTLD_DEFAULT, "wifia_Clnt_getClntHandleInfo");
    fn_WDMS_WiFiDisconnectAP_Req = dlsym(RTLD_DEFAULT, "WDMS_WiFiDisconnectAP_Req");
    fn_WDMS_WiFiPassiveScan_Req = dlsym(RTLD_DEFAULT, "WDMS_WiFiPassiveScan_Req");
    fn_WCP_syc_setflg = dlsym(RTLD_DEFAULT, "WCP_syc_setflg");
}

static bool read_wcm_state_locked(uint32_t *mode, uint32_t *basic, uint32_t *periodic)
{
    if (!g_wcm_ctl_ctx) {
        *mode = *basic = *periodic = 0;
        return false;
    }
    const uint32_t *words = (const uint32_t *)g_wcm_ctl_ctx;
    *mode = __atomic_load_n(&words[0], __ATOMIC_ACQUIRE);
    *basic = __atomic_load_n(&words[1], __ATOMIC_ACQUIRE);
    *periodic = __atomic_load_n(&words[2], __ATOMIC_ACQUIRE);
    return true;
}

static void wake_wifia(void)
{
    if (fn_WCP_syc_setflg)
        (void)fn_WCP_syc_setflg(0x2041002fu, 8u);
}

static void wake_wificm(void)
{
    if (fn_WCP_syc_setflg)
        (void)fn_WCP_syc_setflg(0x2041002eu, 1u);
}

static void wake_csr(void)
{
    pthread_mutex_lock(&g_lock);
    uint16_t h = g_bgint_handle;
    bool ok = g_scheduler_ready && h < 16;
    pthread_mutex_unlock(&g_lock);
    if (ok)
        CsrSchedBgintSet(h);
}

static void request_wifia_cmd_locked(enum wifia_cmd_kind cmd)
{
    g_pending_wifia_cmd = cmd;
    g_last_action_ms = mono_ms();
    g_action_attempts++;
}

static bool valid_local_ap_mac(const uint8_t mac[6])
{
    static const uint8_t zero[6] = {0};
    static const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    if (!memcmp(mac, zero, 6) || !memcmp(mac, bcast, 6))
        return false;
    /* Unicast (bit 0 == 0) AND locally administered (bit 1 == 1) per PSID 0x8042 */
    return (mac[0] & 0x03u) == 0x02u;
}

/* ---------------- CSR Synergy Thread: SME Secondary VIF & NME AP -------- */

extern uint32_t CsrSchedTimerSet(uint32_t, void (*)(uint16_t, void *), uint16_t, void *);
extern uint8_t CsrSchedTimerCancel(uint32_t, uint16_t *, void **);
static uint32_t g_verify_timer;
static void verify_timer_fire(uint16_t q, void *data)
{
    g_verify_timer = 0;
    CsrSchedMessagePut(q, BRIDGE_CMD_FAMILY, data);
}
static void post_self_csr_cmd(const struct csr_task_cmd *cmd)
{
    uint16_t q = CsrSchedTaskQueueGet();
    if (q >= 0x800)
        return;
    struct csr_task_cmd *copy = CsrPmemAlloc(sizeof *copy);
    if (!copy)
        return;
    *copy = *cmd;
    if (g_verify_timer) {
        CsrPmemFree(copy);
        return;
    }
    g_verify_timer = CsrSchedTimerSet(25000, verify_timer_fire, q, copy);
    if (!g_verify_timer)
        CsrPmemFree(copy);
}

static void csr_bgint_callback(void *unused)
{
    (void)unused;
    struct csr_task_cmd cmd = {0};
    uint16_t q = UINT16_MAX;

    pthread_mutex_lock(&g_lock);
    if (g_pending_csr_cmd.op != CSR_CMD_NONE && g_ap_queue < 0x800) {
        cmd = g_pending_csr_cmd;
        memset(&g_pending_csr_cmd, 0, sizeof g_pending_csr_cmd);
        q = g_ap_queue;
    }
    pthread_mutex_unlock(&g_lock);

    if (cmd.op != CSR_CMD_NONE && q < 0x800) {
        struct csr_task_cmd *copy = CsrPmemAlloc(sizeof *copy);
        if (copy) {
            *copy = cmd;
            CsrSchedMessagePut(q, BRIDGE_CMD_FAMILY, copy);
        }
        secure_wipe(&cmd, sizeof cmd);
    }
}

/*
 * Verify directly on the CSR Synergy thread that NME has processed
 * CsrWifiSmeInterfaceAddInd (0x8024) -> CsrWifiNmeInterfaceCfgInit (0x3016943bb0)
 * for `tag` with the exact returned local `mac` and idle role (0xff).
 */
static int nme_check_vif_registered_on_csr(uint16_t tag, const uint8_t mac[6])
{
    if (!g_nme_fsm_ctx)
        return -1;
    const uint8_t *rec = (const uint8_t *)CsrWifiNmeInterfaceCfgGet(g_nme_fsm_ctx, tag);
    if (!rec)
        return 0; /* Not yet registered in NME */
    uint16_t rec_tag = 0;
    memcpy(&rec_tag, rec + NME_CFG_OFF_TAG, sizeof rec_tag);
    uint8_t rec_role = rec[NME_CFG_OFF_ROLE];
    if (rec_tag != tag)
        return -2;
    if (rec_role != NME_ROLE_IDLE)
        return -3;
    if (memcmp(rec + NME_CFG_OFF_MAC, mac, 6) != 0)
        return -4;
    return 1;
}

static int nme_check_vif_removed_on_csr(uint16_t tag)
{
    if (!g_nme_fsm_ctx)
        return -1;
    return CsrWifiNmeInterfaceCfgGet(g_nme_fsm_ctx, tag) == NULL ? 1 : 0;
}

static int send_sme_iface_add_on_csr(void)
{
    uint16_t owner = CsrSchedTaskQueueGet();
    uint16_t dst = CSR_WIFI_SME_IFACEQUEUE;
    if (owner >= 0x800 || dst >= 0x800 || owner == dst)
        return -1;
    if (!g_nme_fsm_ctx)
        return -4;
    /* Refuse to collide with or seize any pre-existing secondary NME interface */
    if (CsrWifiNmeInterfaceCfgGet(g_nme_fsm_ctx, 1) != NULL ||
        CsrWifiNmeInterfaceCfgGet(g_nme_fsm_ctx, 2) != NULL) {
        return -5;
    }

    struct csr_sme_iface_add_req *m = CsrPmemAlloc(sizeof *m);
    if (!m)
        return -3;
    memset(m, 0, sizeof *m);
    m->header = (struct csr_event){SME_INTERFACE_ADD_REQ, SME_FAMILY, dst, owner, NULL};
    /* Stock SME 0x30169f8d30 requires BroadcastBssid and generates local 02:... MAC */
    memset(m->address, 0xff, sizeof m->address);
    CsrSchedMessagePut(dst, SME_FAMILY, m);
    return 0;
}

static int send_sme_iface_del_on_csr(uint16_t tag)
{
    uint16_t owner = CsrSchedTaskQueueGet();
    uint16_t dst = CSR_WIFI_SME_IFACEQUEUE;
    if (owner >= 0x800 || dst >= 0x800 || owner == dst)
        return -1;
    if (tag == 0 || tag > 2)
        return -2; /* NEVER delete primary station tag 0 */

    struct csr_sme_iface_del_req *m = CsrPmemAlloc(sizeof *m);
    if (!m)
        return -3;
    memset(m, 0, sizeof *m);
    m->header = (struct csr_event){SME_INTERFACE_DEL_REQ, SME_FAMILY, dst, owner, NULL};
    m->tag = tag;
    CsrSchedMessagePut(dst, SME_FAMILY, m);
    return 0;
}

#include "ap_lower.inc"
static int send_nme_ap_start_on_csr(const struct csr_task_cmd *cmd)
{
    uint16_t owner = CsrSchedTaskQueueGet();
    uint16_t dst = CSR_WIFI_NME_IFACEQUEUE;
    if (owner >= 0x800 || dst >= 0x800 || owner == dst)
        return -1;
    if (cmd->tag == 0 || cmd->tag > 2)
        return -4;

    size_t ssid_len = strnlen(cmd->ssid, 32);
    size_t pass_len = strnlen(cmd->passphrase, 63);
    if (!ssid_len || pass_len < 8)
        return -2;

    struct csr_nme_ap_start_req *m = CsrPmemAlloc(sizeof *m);
    if (!m)
        return -3;
    memset(m, 0, sizeof *m);

    m->header = (struct csr_event){NME_AP_START_REQ, NME_AP_FAMILY, dst, owner, NULL};
    m->tag = cmd->tag;
    m->type = AP_TYPE_LEGACY;
    m->hidden = 0;
    m->ssid_len = (uint8_t)ssid_len;
    memcpy(m->ssid, cmd->ssid, ssid_len);
    m->auth = AP_AUTH_PERSONAL;
    m->support = AP_SUPP_WPA2_PSK;
    m->credential = AP_CRED_PASSPHRASE;
    m->cipher = AP_CIPHER_CCMP;

    uint8_t clients = (cmd->max_clients >= 1 && cmd->max_clients <= 8) ? cmd->max_clients : 2;
    /* Stock wcm_wifi_ctl_CsrWifiNmeApConfigSetReqSend (0x3016b1b9b0) enables
     * WMM (0x80a3=1) and populates the 4 WMM EDCA AC parameter sets
     * (0x80b3..0x80bc, indices 1..4) from 0x3016b0664e..0x3016b06726. Also
     * clear default SPP A-MSDU Capable (0x0400) in RSN Capabilities (0x8025). */
    static const struct ap_ac_params bc_ac[4] = {
        {4, 10, 3, 0, 0x0000}, /* AC_BE */
        {4, 10, 7, 0, 0x0000}, /* AC_BK */
        {3, 4, 2, 0, 0x005e},  /* AC_VI */
        {2, 3, 2, 0, 0x002f}   /* AC_VO */
    };
    static const uint8_t rsn_caps[4] = {0x2f, 0x11, 0x0c, 0x00};
    unsigned mib_err =
        (cmd->channel != AP_CH) || CsrWifiMibEncodeUint(&m->values, MIB_MAX_CONNS, clients, 0) ||
        CsrWifiMibEncodeBool(&m->values, MIB_WPS_ENABLE, 0, 0) ||
        CsrWifiMibEncodeUint(&m->values, MIB_BEACON_CHANNEL, AP_CH, 0) ||
        CsrWifiMibEncodeUint(&m->values, MIB_AP_DTIM_PERIOD, 1, 0) ||
        CsrWifiMibEncodeBool(&m->values, MIB_WMM_ENABLED, 1, 0) ||
        CsrWifiMibEncodeOctet(&m->values, MIB_RSN_CAPABILITIES, sizeof rsn_caps, rsn_caps, 0);
    for (uint16_t ac = 0; !mib_err && ac < 4; ++ac) {
        uint16_t idx = (uint16_t)(ac + 1);
        mib_err = CsrWifiMibEncodeUint(&m->values, MIB_AP_AC_CWMIN, ap_ac[ac].cwmin, idx) ||
                  CsrWifiMibEncodeUint(&m->values, MIB_AP_AC_CWMAX, ap_ac[ac].cwmax, idx) ||
                  CsrWifiMibEncodeUint(&m->values, MIB_AP_AC_AIFS, ap_ac[ac].aifs, idx) ||
                  CsrWifiMibEncodeUint(&m->values, MIB_AP_AC_TXOP, ap_ac[ac].txop, idx) ||
                  CsrWifiMibEncodeBool(&m->values, MIB_AP_AC_ACM, ap_ac[ac].acm, idx) ||
                  CsrWifiMibEncodeUint(&m->values, MIB_BC_AC_CWMIN, bc_ac[ac].cwmin, idx) ||
                  CsrWifiMibEncodeUint(&m->values, MIB_BC_AC_CWMAX, bc_ac[ac].cwmax, idx) ||
                  CsrWifiMibEncodeUint(&m->values, MIB_BC_AC_AIFS, bc_ac[ac].aifs, idx) ||
                  CsrWifiMibEncodeUint(&m->values, MIB_BC_AC_TXOP, bc_ac[ac].txop, idx) ||
                  CsrWifiMibEncodeBool(&m->values, MIB_BC_AC_ACM, bc_ac[ac].acm, idx);
    }
    if (mib_err) {
        if (m->values.data)
            CsrPmemFree(m->values.data);
        CsrPmemFree(m);
        return -21;
    }

    m->passphrase = CsrPmemAlloc(pass_len + 1);
    if (!m->values.data || !m->passphrase) {
        if (m->values.data)
            CsrPmemFree(m->values.data);
        if (m->passphrase)
            CsrPmemFree(m->passphrase);
        CsrPmemFree(m);
        return -3;
    }
    memcpy(m->passphrase, cmd->passphrase, pass_len + 1);
    CsrSchedMessagePut(dst, NME_AP_FAMILY, m);
    return 0;
}

static int send_nme_ap_stop_on_csr(uint16_t tag)
{
    uint16_t owner = CsrSchedTaskQueueGet();
    uint16_t dst = CSR_WIFI_NME_IFACEQUEUE;
    if (owner >= 0x800 || dst >= 0x800 || owner == dst)
        return -1;
    if (tag == 0 || tag > 2)
        return -2;

    struct csr_nme_ap_stop_req *m = CsrPmemAlloc(sizeof *m);
    if (!m)
        return -3;
    memset(m, 0, sizeof *m);
    m->header = (struct csr_event){NME_AP_STOP_REQ, NME_AP_FAMILY, dst, owner, NULL};
    m->tag = tag;
    CsrSchedMessagePut(dst, NME_AP_FAMILY, m);
    return 0;
}

static void complete_vif_deleted_locked(void)
{
    g_deleted_confirmed = true;
    g_csr_inflight = CSR_INFLIGHT_NONE;
    g_vif_added = false;
    g_nme_vif_ready = false;
    g_vif_tainted = false;
    g_ap_tag = UINT16_MAX;
    memset(g_ap_mac, 0, sizeof g_ap_mac);
    set_phase_locked(BRIDGE_PHASE_STA_ON, "secondary_vif_deleted_restoring_sta");
}

static void ap_task_init(void **instance)
{
    *instance = NULL;
    uint16_t bg = CsrSchedBgintReg(csr_bgint_callback, NULL, "GR86 AP wake");
    pthread_mutex_lock(&g_lock);
    g_bgint_handle = bg;
    g_scheduler_ready = (channel_abi && g_ap_queue < 0x800 && bg < 16 && g_nme_fsm_ctx != NULL);
    if (g_scheduler_ready && g_phase == BRIDGE_PHASE_UNINIT) {
        set_phase_locked(BRIDGE_PHASE_IDLE, "csr_scheduler_ready");
    } else if (!g_scheduler_ready) {
        set_phase_locked(BRIDGE_PHASE_ERROR,
                         channel_abi ? "bgint_queue_or_nme_ctx_missing" : "channel_abi_mismatch");
    }
    pthread_mutex_unlock(&g_lock);
    bridge_log("ap_task_init queue=%u bgint=%u nme_ctx=%d ready=%d channel_abi=%d sme_ctx=%d",
               (unsigned)g_ap_queue, (unsigned)bg, (int)(g_nme_fsm_ctx != NULL),
               (int)g_scheduler_ready, (int)channel_abi, atomic_load(&sme_context) != NULL);
}

static void ap_task_deinit(void **instance)
{
    (void)instance;
    if (g_verify_timer) {
        void *p = NULL;
        uint16_t a = 0;
        if (CsrSchedTimerCancel(g_verify_timer, &a, &p) && p)
            CsrPmemFree(p);
        g_verify_timer = 0;
    }
    uint16_t fam = 0;
    void *msg = NULL;
    while (CsrSchedMessageGet(&fam, &msg)) {
        if (fam == BRIDGE_CMD_FAMILY)
            secure_wipe(msg, sizeof(struct csr_task_cmd));
        else if (fam == NME_AP_FAMILY)
            CsrWifiNmeApFreeUpstreamMessageContents(fam, msg);
        else if (fam == SME_FAMILY)
            CsrWifiSmeFreeUpstreamMessageContents(fam, msg);
        CsrPmemFree(msg);
    }
    pthread_mutex_lock(&g_lock);
    g_scheduler_ready = false;
    if (g_bgint_handle < 16) {
        CsrSchedBgintUnreg(g_bgint_handle);
        g_bgint_handle = UINT16_MAX;
    }
    pthread_mutex_unlock(&g_lock);
}

static bool csr_cmd_current_locked(const struct csr_task_cmd *cmd)
{
    if (!cmd->generation || cmd->generation != g_generation)
        return false;
    if (cmd->op != CSR_CMD_VIF_ADD && cmd->tag != g_ap_tag)
        return false;
    switch (cmd->op) {
        case CSR_CMD_VIF_ADD:
            return g_phase == BRIDGE_PHASE_VIF_ADDING && !g_stop_requested && !g_vif_added &&
                   g_csr_inflight == CSR_INFLIGHT_NONE;
        case CSR_CMD_VERIFY_NME_ADD:
            return g_phase == BRIDGE_PHASE_VIF_ADDING && g_vif_added &&
                   g_csr_inflight == CSR_INFLIGHT_NME_WAIT;
        case CSR_CMD_AP_START:
            return g_phase == BRIDGE_PHASE_AP_STARTING && !g_stop_requested && g_vif_added &&
                   (g_csr_inflight == CSR_INFLIGHT_NONE || g_csr_inflight == CSR_INFLIGHT_AP_START);
        case CSR_CMD_AP_STOP:
            return g_phase == BRIDGE_PHASE_AP_STOPPING && g_nme_ap_live &&
                   (g_csr_inflight == CSR_INFLIGHT_NONE || g_csr_inflight == CSR_INFLIGHT_AP_STOP);
        case CSR_CMD_VIF_DEL:
            return g_phase == BRIDGE_PHASE_VIF_DELETING && g_vif_added && !g_nme_ap_live &&
                   (g_csr_inflight == CSR_INFLIGHT_NONE || g_csr_inflight == CSR_INFLIGHT_VIF_DEL);
        case CSR_CMD_VERIFY_NME_DEL:
            return g_vif_added && !g_nme_ap_live && g_csr_inflight == CSR_INFLIGHT_NME_WAIT &&
                   (g_phase == BRIDGE_PHASE_VIF_DELETING || g_phase == BRIDGE_PHASE_ERROR);
        default:
            return false;
    }
}
static void handle_bridge_csr_cmd(struct csr_task_cmd *cmd)
{
    pthread_mutex_lock(&g_lock);
    bool current = csr_cmd_current_locked(cmd);
    pthread_mutex_unlock(&g_lock);
    if (!current)
        return;
    if (cmd->op == CSR_CMD_VIF_ADD) {
        int rc = send_sme_iface_add_on_csr();
        pthread_mutex_lock(&g_lock);
        if (rc == 0) {
            g_csr_inflight = CSR_INFLIGHT_VIF_ADD;
            set_detail_locked("sme_iface_add_req_sent");
        } else {
            g_csr_inflight = CSR_INFLIGHT_NONE;
            char why[64];
            snprintf(why, sizeof why, "sme_iface_add_send_failed(%d)", rc);
            begin_abort_to_error_locked(why);
        }
        pthread_mutex_unlock(&g_lock);
        bridge_log("CSR_WIFI_SME_INTERFACE_ADD_REQ sent rc=%d", rc);
        return;
    }

    if (cmd->op == CSR_CMD_VERIFY_NME_ADD) {
        uint8_t mac[6] = {0};
        uint16_t tag = UINT16_MAX;
        bool stop_now = false;
        pthread_mutex_lock(&g_lock);
        tag = g_ap_tag;
        memcpy(mac, g_ap_mac, 6);
        stop_now = g_stop_requested;
        pthread_mutex_unlock(&g_lock);

        int vrc = (tag != 0 && tag <= 2) ? nme_check_vif_registered_on_csr(tag, mac) : -2;
        if (vrc == 0 && cmd->verify_attempt < NME_VERIFY_MAX_TICKS) {
            struct csr_task_cmd retry = *cmd;
            retry.verify_attempt++;
            post_self_csr_cmd(&retry);
            return;
        }

        pthread_mutex_lock(&g_lock);
        if (!csr_cmd_current_locked(cmd)) {
            pthread_mutex_unlock(&g_lock);
            return;
        }
        stop_now = g_stop_requested;
        if (vrc == 1 && !stop_now) {
            g_csr_inflight = CSR_INFLIGHT_NONE;
            g_nme_vif_ready = true;
            set_phase_locked(BRIDGE_PHASE_AP_STARTING, "nme_vif_registered_ready");
        } else if (stop_now) {
            g_csr_inflight = CSR_INFLIGHT_NONE;
            set_phase_locked(BRIDGE_PHASE_VIF_DELETING, "cancelled_after_vif_add");
        } else {
            g_csr_inflight = CSR_INFLIGHT_NONE;
            char why[64];
            snprintf(why, sizeof why, "nme_vif_verify_failed(%d)", vrc);
            begin_abort_to_error_locked(why);
        }
        pthread_mutex_unlock(&g_lock);
        bridge_log("NME secondary VIF verify tag=%u rc=%d attempts=%u", (unsigned)tag, vrc,
                   (unsigned)cmd->verify_attempt);
        return;
    }

    if (cmd->op == CSR_CMD_AP_START) {
        uint8_t mac[6] = {0};
        pthread_mutex_lock(&g_lock);
        memcpy(mac, g_ap_mac, 6);
        pthread_mutex_unlock(&g_lock);

        /* Re-verify NME registration right on CSR thread immediately prior to send */
        int vrc = nme_check_vif_registered_on_csr(cmd->tag, mac);
        bool ready = vrc == 1 && cmd->channel == AP_CH && channel_preflight(cmd->tag, mac);
        pthread_mutex_lock(&g_lock);
        ready = ready && csr_cmd_current_locked(cmd);
        pthread_mutex_unlock(&g_lock);
        bool lower_ok = ready && nme_lower_bind(CsrSchedTaskQueueGet(), 1, cmd->generation,
                                                cmd->tag, cmd->tag, mac, lower_observed, NULL);
        int rc = lower_ok ? send_nme_ap_start_on_csr(cmd) : (ready ? -20 : -22);
        pthread_mutex_lock(&g_lock);
        if (rc == 0) {
            g_csr_inflight = CSR_INFLIGHT_AP_START;
            set_detail_locked("nme_ap_start_req_sent tag=%u ch=%u", (unsigned)cmd->tag,
                              (unsigned)cmd->channel);
        } else {
            g_csr_inflight = CSR_INFLIGHT_NONE;
            char why[64];
            snprintf(why, sizeof why, "nme_ap_start_send_failed(%d)", rc);
            begin_abort_to_error_locked(why);
        }
        pthread_mutex_unlock(&g_lock);
        bridge_log("CSR_WIFI_NME_AP_START_REQ sent tag=%u rc=%d ch=%u", (unsigned)cmd->tag, rc,
                   (unsigned)cmd->channel);
        return;
    }

    if (cmd->op == CSR_CMD_AP_STOP) {
        int rc = send_nme_ap_stop_on_csr(cmd->tag);
        pthread_mutex_lock(&g_lock);
        if (rc == 0) {
            g_csr_inflight = CSR_INFLIGHT_AP_STOP;
            set_detail_locked("nme_ap_stop_req_sent tag=%u", (unsigned)cmd->tag);
        } else {
            g_csr_inflight = CSR_INFLIGHT_NONE;
            g_vif_tainted = true;
            set_phase_locked(BRIDGE_PHASE_ERROR, "nme_ap_stop_send_failed_vif_held");
        }
        pthread_mutex_unlock(&g_lock);
        bridge_log("CSR_WIFI_NME_AP_STOP_REQ sent tag=%u rc=%d", (unsigned)cmd->tag, rc);
        return;
    }

    if (cmd->op == CSR_CMD_VIF_DEL) {
        int rc = send_sme_iface_del_on_csr(cmd->tag);
        pthread_mutex_lock(&g_lock);
        if (rc == 0) {
            g_csr_inflight = CSR_INFLIGHT_VIF_DEL;
            set_detail_locked("sme_iface_del_req_sent tag=%u", (unsigned)cmd->tag);
        } else {
            g_csr_inflight = CSR_INFLIGHT_NONE;
            g_vif_tainted = true;
            set_phase_locked(BRIDGE_PHASE_ERROR, "sme_iface_del_send_failed_vif_held");
        }
        pthread_mutex_unlock(&g_lock);
        bridge_log("CSR_WIFI_SME_INTERFACE_DEL_REQ sent tag=%u rc=%d", (unsigned)cmd->tag, rc);
        return;
    }

    if (cmd->op == CSR_CMD_VERIFY_NME_DEL) {
        int vrc = nme_check_vif_removed_on_csr(cmd->tag);
        if (vrc == 0 && cmd->verify_attempt < NME_VERIFY_MAX_TICKS) {
            struct csr_task_cmd retry = *cmd;
            retry.verify_attempt++;
            post_self_csr_cmd(&retry);
            return;
        }
        pthread_mutex_lock(&g_lock);
        if (!csr_cmd_current_locked(cmd)) {
            pthread_mutex_unlock(&g_lock);
            return;
        }
        if (vrc == 1) {
            complete_vif_deleted_locked();
        } else {
            g_csr_inflight = CSR_INFLIGHT_NONE;
            g_vif_tainted = true;
            set_phase_locked(BRIDGE_PHASE_ERROR, "nme_vif_still_present_after_del_cfm");
        }
        pthread_mutex_unlock(&g_lock);
        bridge_log("NME secondary VIF removal check tag=%u rc=%d attempts=%u", (unsigned)cmd->tag,
                   vrc, (unsigned)cmd->verify_attempt);
    }
}

static void ap_task_handler(void **instance)
{
    (void)instance;
    uint16_t fam = 0;
    void *msg = NULL;
    if (!CsrSchedMessageGet(&fam, &msg) || !msg)
        return;

    if (fam == BRIDGE_CMD_FAMILY) {
        struct csr_task_cmd *cmd = (struct csr_task_cmd *)msg;
        if (cmd->op == CSR_CMD_LOWER) {
            lower_queued = false;
            pthread_mutex_lock(&g_lock);
            lower_progress_locked();
            pthread_mutex_unlock(&g_lock);
        } else
            handle_bridge_csr_cmd(cmd);
        secure_wipe(cmd, sizeof *cmd);
        CsrPmemFree(cmd);
        return;
    }

    if (fam == SME_FAMILY) {
        uint16_t hdr[4] = {0};
        memcpy(hdr, msg, sizeof hdr);

        if (hdr[0] == SME_INTERFACE_ADD_CFM) {
            uint16_t tag = 0, status = 0;
            uint8_t mac[6] = {0};
            memcpy(&tag, (const uint8_t *)msg + 0x10, 2);
            memcpy(&status, (const uint8_t *)msg + 0x12, 2);
            memcpy(mac, (const uint8_t *)msg + 0x14, 6);
            bridge_log("CSR_WIFI_SME_INTERFACE_ADD_CFM tag=%u status=0x%x", (unsigned)tag,
                       (unsigned)status);

            bool post_nme_wait = false;
            pthread_mutex_lock(&g_lock);
            g_last_sme_status = status;
            if (status == 0) {
                bool valid_id = (tag != 0 && tag <= 2 && valid_local_ap_mac(mac));
                if (!valid_id) {
                    g_csr_inflight = CSR_INFLIGHT_NONE;
                    if (tag != 0 && tag <= 2) {
                        g_vif_added = true;
                        g_ap_tag = tag;
                        begin_abort_to_error_locked("sme_iface_add_invalid_local_mac");
                    } else {
                        g_vif_tainted = true;
                        set_phase_locked(BRIDGE_PHASE_ERROR, "sme_iface_add_unexpected_tag");
                    }
                } else {
                    g_vif_added = true;
                    g_ap_tag = tag;
                    memcpy(g_ap_mac, mac, 6);
                    if (g_stop_requested || g_phase != BRIDGE_PHASE_VIF_ADDING) {
                        g_csr_inflight = CSR_INFLIGHT_NONE;
                        set_phase_locked(BRIDGE_PHASE_VIF_DELETING, "stop_during_vif_add");
                    } else {
                        int vrc = nme_check_vif_registered_on_csr(tag, mac);
                        if (vrc == 1) {
                            g_csr_inflight = CSR_INFLIGHT_NONE;
                            g_nme_vif_ready = true;
                            set_phase_locked(BRIDGE_PHASE_AP_STARTING, "nme_vif_registered_ready");
                        } else if (vrc == 0) {
                            g_csr_inflight = CSR_INFLIGHT_NME_WAIT;
                            set_detail_locked("waiting_for_nme_iface_add_ind tag=%u",
                                              (unsigned)tag);
                            post_nme_wait = true;
                        } else {
                            g_csr_inflight = CSR_INFLIGHT_NONE;
                            char why[64];
                            snprintf(why, sizeof why, "nme_vif_mismatch(%d)", vrc);
                            lower_hold_locked(why);
                        }
                    }
                }
            } else {
                g_csr_inflight = CSR_INFLIGHT_NONE;
                g_vif_added = false;
                char why[64];
                snprintf(why, sizeof why, "sme_iface_add_cfm_err(0x%x)", (unsigned)status);
                if (g_stop_requested && !g_aborting_to_error) {
                    set_phase_locked(BRIDGE_PHASE_STA_ON, "cancelled_vif_add_rejected");
                } else {
                    lower_hold_locked(why);
                }
            }
            uint64_t gen = g_generation;
            pthread_mutex_unlock(&g_lock);

            if (post_nme_wait) {
                struct csr_task_cmd wait_cmd = {.op = CSR_CMD_VERIFY_NME_ADD,
                                                .generation = gen,
                                                .tag = tag,
                                                .verify_attempt = 1};
                post_self_csr_cmd(&wait_cmd);
            }
        } else if (hdr[0] == SME_INTERFACE_DEL_CFM) {
            uint16_t tag = 0, status = 0;
            memcpy(&tag, (const uint8_t *)msg + 0x10, 2);
            memcpy(&status, (const uint8_t *)msg + 0x12, 2);
            bridge_log("CSR_WIFI_SME_INTERFACE_DEL_CFM tag=%u status=0x%x", (unsigned)tag,
                       (unsigned)status);

            bool post_nme_del_wait = false;
            uint64_t gen = 0;
            pthread_mutex_lock(&g_lock);
            g_last_sme_status = status;
            gen = g_generation;
            if (g_vif_added && tag == g_ap_tag && status == 0) {
                int vrc = nme_check_vif_removed_on_csr(tag);
                if (vrc == 1) {
                    complete_vif_deleted_locked();
                } else if (vrc == 0) {
                    g_csr_inflight = CSR_INFLIGHT_NME_WAIT;
                    set_detail_locked("waiting_for_nme_iface_del_ind tag=%u", (unsigned)tag);
                    post_nme_del_wait = true;
                } else {
                    g_csr_inflight = CSR_INFLIGHT_NONE;
                    g_vif_tainted = true;
                    set_phase_locked(BRIDGE_PHASE_ERROR, "nme_ctx_lost_during_vif_del");
                }
            } else if (g_vif_added && tag == g_ap_tag) {
                g_csr_inflight = CSR_INFLIGHT_NONE;
                g_vif_tainted = true;
                set_phase_locked(BRIDGE_PHASE_ERROR, "sme_iface_del_rejected_sta_held");
                set_detail_locked("sme_iface_del_cfm_err tag=%u status=0x%x", (unsigned)tag,
                                  (unsigned)status);
            }
            pthread_mutex_unlock(&g_lock);

            if (post_nme_del_wait) {
                struct csr_task_cmd wait_cmd = {.op = CSR_CMD_VERIFY_NME_DEL,
                                                .generation = gen,
                                                .tag = tag,
                                                .verify_attempt = 1};
                post_self_csr_cmd(&wait_cmd);
            }
        }
        CsrWifiSmeFreeUpstreamMessageContents(fam, msg);
        CsrPmemFree(msg);
        return;
    }

    if (fam == NME_AP_FAMILY) {
        uint16_t hdr[4] = {0};
        memcpy(hdr, msg, sizeof hdr);
        if (hdr[0] == NME_AP_START_CFM) {
            uint16_t cfm[2] = {0};
            uint32_t mib_err = 0;
            memcpy(cfm, (const uint8_t *)msg + 0x10, sizeof cfm);
            memcpy(&mib_err, (const uint8_t *)msg + 0x38, sizeof mib_err);
            bridge_log("CSR_WIFI_NME_AP_START_CFM tag=%u status=0x%x mib_err=%u", (unsigned)cfm[0],
                       (unsigned)cfm[1], (unsigned)mib_err);

            pthread_mutex_lock(&g_lock);
            if (cfm[0] == g_ap_tag && g_phase == BRIDGE_PHASE_AP_STARTING &&
                g_csr_inflight == CSR_INFLIGHT_AP_START && hdr[1] == fam && hdr[2] == g_ap_queue &&
                hdr[3] == CSR_WIFI_NME_IFACEQUEUE) {
                g_csr_inflight = CSR_INFLIGHT_NONE;
                g_last_csr_status = cfm[1];
                g_last_mib_errors = mib_err;
                if (cfm[1] == 0 && mib_err == 0) {
                    g_nme_ap_live = true;
                    lower_progress_locked();
                } else {
                    lower_drain_locked();
                    g_nme_ap_live = false;
                    g_rearm_blocked = true;
                    char why[80];
                    snprintf(why, sizeof why, "nme_ap_start_cfm_err status=0x%x mib=%u",
                             (unsigned)cfm[1], (unsigned)mib_err);
                    lower_hold_locked(why);
                }
            }
            pthread_mutex_unlock(&g_lock);
        } else if (hdr[0] == NME_AP_STOP_CFM) {
            uint16_t cfm[2] = {0};
            memcpy(cfm, (const uint8_t *)msg + 0x10, sizeof cfm);
            bridge_log("CSR_WIFI_NME_AP_STOP_CFM tag=%u status=0x%x", (unsigned)cfm[0],
                       (unsigned)cfm[1]);
            pthread_mutex_lock(&g_lock);
            if (cfm[0] == g_ap_tag && g_phase == BRIDGE_PHASE_AP_STOPPING &&
                g_csr_inflight == CSR_INFLIGHT_AP_STOP && hdr[1] == fam && hdr[2] == g_ap_queue &&
                hdr[3] == CSR_WIFI_NME_IFACEQUEUE) {
                g_csr_inflight = CSR_INFLIGHT_NONE;
                g_last_csr_status = cfm[1];
                if (cfm[1]) {
                    lower_drain_locked();
                    lower_hold_locked("nme_ap_stop_rejected_sta_held");
                } else {
                    lower.stop_confirmed = true;
                    lower_progress_locked();
                }
            }
            pthread_mutex_unlock(&g_lock);
        }
        CsrWifiNmeApFreeUpstreamMessageContents(fam, msg);
        CsrPmemFree(msg);
        return;
    }

    CsrPmemFree(msg);
}

/* ---------------- WIFIA Thread: Local COMCTL Commands ------------------- */

static bool wifia_ready_to_send(void)
{
    if (!fn_WIFIA_GetInitFlg || !fn_Wifia_Clnt_SendCmd)
        return false;
    uint32_t init_flg = 0;
    fn_WIFIA_GetInitFlg(&init_flg);
    if (init_flg != 2)
        return false;
    if (fn_WIFIA_Que_front && fn_WIFIA_Que_front() != NULL)
        return false;
    if (fn_wifia_getClntHandleInfo) {
        const uint32_t *info = fn_wifia_getClntHandleInfo();
        if (!info || !(info[1] & 1u) || !info[0])
            return false;
    }
    return true;
}

static void execute_pending_wifia_on_thread(void)
{
    enum wifia_cmd_kind cmd = WIFIA_CMD_NONE;
    pthread_mutex_lock(&g_lock);
    g_wifia_seen = true;
    cmd = g_pending_wifia_cmd;
    pthread_mutex_unlock(&g_lock);

    if (cmd == WIFIA_CMD_NONE || !wifia_ready_to_send())
        return;

    pthread_mutex_lock(&g_lock);
    cmd = g_pending_wifia_cmd;
    g_pending_wifia_cmd = WIFIA_CMD_NONE;
    if (cmd == WIFIA_CMD_SWITCH_OFF) {
        uint32_t mode, basic, periodic;
        if (g_phase != BRIDGE_PHASE_STA_ON || g_prior_mode != 1 || g_force_sta_on || g_vif_added ||
            g_vif_tainted || g_nme_ap_live || g_csr_inflight ||
            !read_wcm_state_locked(&mode, &basic, &periodic) || mode != 2 || basic != 0xa00)
            cmd = WIFIA_CMD_NONE;
    }
    pthread_mutex_unlock(&g_lock);

    if (cmd == WIFIA_CMD_NONE)
        return;

    uint8_t pkt[8] = {0};
    unsigned len = 6;
    const char *label = "unknown";
    switch (cmd) {
        case WIFIA_CMD_SWITCH_OFF:
            /* A14 WIFIA_Create_SendData_SwitchOff, distinct from StaOff. */
            pkt[3] = 0x10;
            pkt[5] = 0x01;
            len = 6;
            label = "SwitchOff(RouterOff)";
            break;
        case WIFIA_CMD_SWITCH_STA:
            pkt[3] = 0x10;
            pkt[4] = 0x00;
            pkt[5] = 0x02;
            len = 6;
            label = "SwitchSta(RouterOn)";
            break;
        case WIFIA_CMD_PASSIVE_SCAN_OFF:
            pkt[3] = 0x10;
            pkt[4] = 0x01;
            pkt[5] = 0x0c;
            len = 6;
            label = "PassiveScanOff";
            break;
        case WIFIA_CMD_AP_CON_CANCEL:
            pkt[3] = 0x10;
            pkt[4] = 0x01;
            pkt[5] = 0x06;
            len = 6;
            label = "ApConCancel";
            break;
        case WIFIA_CMD_AP_DISCONNECT:
            pkt[3] = 0x10;
            pkt[4] = 0x01;
            pkt[5] = 0x05;
            len = 6;
            label = "ApDisConnect";
            break;
        case WIFIA_CMD_STA_OFF:
            pkt[3] = 0x10;
            pkt[4] = 0x01;
            pkt[5] = 0x02;
            len = 6;
            label = "StaOff";
            break;
        case WIFIA_CMD_STA_ON:
            pkt[0] = 0x02;
            pkt[3] = 0x10;
            pkt[4] = 0x01;
            pkt[5] = 0x01;
            pkt[6] = 0x1e;
            pkt[7] = 0x0a;
            len = 8;
            label = "StaOn(30,10)";
            break;
        default:
            return;
    }

    unsigned sent = 0;
    unsigned long rc = fn_Wifia_Clnt_SendCmd(0, pkt, len, &sent);
    bridge_log("WIFIA COMCTL %s -> rc=%lu sent=%u/%u", label, rc, sent, len);
}

/* ---------------- Periodic State Machine Driver (50ms tick) ------------- */

static void finish_restore_locked(const char *reason, bool kick_autoconnect, bool confirmed)
{
    if (!g_deleted_confirmed || !lower.stop_confirmed || lower.failed ||
        lower.seen != LOWER_ALL_MASK || !nme_lower_can_reuse() || g_vif_added || g_vif_tainted ||
        g_nme_ap_live || g_csr_inflight != CSR_INFLIGHT_NONE || g_aborting_to_error || !confirmed)
        g_rearm_blocked = true;
    g_nme_ap_live = false;
    g_csr_inflight = CSR_INFLIGHT_NONE;
    g_stop_requested = false;
    g_pending_wifia_cmd = WIFIA_CMD_NONE;
    memset(&g_pending_csr_cmd, 0, sizeof g_pending_csr_cmd);
    secure_wipe(g_passphrase, sizeof g_passphrase);

    atomic_store(&g_freeze_station, false);
    if (kick_autoconnect)
        g_pending_wificm_kick = true;

    if (g_aborting_to_error) {
        g_aborting_to_error = false;
        char saved[96];
        snprintf(saved, sizeof saved, "%s", g_abort_error_detail);
        set_phase_locked(BRIDGE_PHASE_ERROR, saved);
    } else if (g_phase != BRIDGE_PHASE_ERROR) {
        g_sessions_completed++;
        set_phase_locked(BRIDGE_PHASE_IDLE, reason);
    }
}

static void step_state_machine(void)
{
    bool do_wifia_wake = false;
    bool do_csr_wake = false;
    bool do_wificm_wake = false;
    bool call_wdms_discon = false;
    bool call_wdms_scan_stop = false;

    pthread_mutex_lock(&g_lock);
    uint64_t now = mono_ms();
    uint32_t mode = 0, basic = 0, periodic = 0;
    bool have_wcm = read_wcm_state_locked(&mode, &basic, &periodic);

    switch (g_phase) {
        case BRIDGE_PHASE_UNINIT:
        case BRIDGE_PHASE_IDLE:
        case BRIDGE_PHASE_ERROR:
            break;

        case BRIDGE_PHASE_WAIT_ROUTER:
            if (g_stop_requested) {
                set_phase_locked(BRIDGE_PHASE_STA_ON, "cancelled_during_router_wait");
                break;
            }
            if (!have_wcm || !g_scheduler_ready)
                break;
            if (mode == 2 && basic == 0xa00) {
                set_phase_locked(BRIDGE_PHASE_VIF_ADDING, "router_powered_sta_off");
            } else if (mode == 3 || mode == 4) {
                set_phase_locked(BRIDGE_PHASE_STOP_SCAN, "router_powered_sta_active");
            } else if (mode == 1 && basic == 0x400) {
                if (g_pending_wifia_cmd == WIFIA_CMD_NONE &&
                    (!g_last_action_ms || now - g_last_action_ms >= 1500) &&
                    g_action_attempts < 4) {
                    request_wifia_cmd_locked(WIFIA_CMD_SWITCH_STA);
                    set_detail_locked("powering_router_on attempt=%u", g_action_attempts);
                    do_wifia_wake = true;
                }
            }
            if (now - g_phase_entered_ms > 10000) {
                set_phase_locked(BRIDGE_PHASE_ERROR, "timeout_waiting_for_router_on");
                atomic_store(&g_freeze_station, false);
            }
            break;

        case BRIDGE_PHASE_STOP_SCAN:
            if (g_stop_requested) {
                set_phase_locked(BRIDGE_PHASE_STA_ON, "cancelled_during_scan_stop");
                break;
            }
            if (!have_wcm)
                break;
            if (mode == 2 && basic == 0xa00) {
                set_phase_locked(BRIDGE_PHASE_VIF_ADDING, "already_sta_off");
                break;
            }
            if (mode == 4 && basic == 0xf00) {
                set_phase_locked(BRIDGE_PHASE_DISCONNECT, "station_associated_disconnecting");
                break;
            }
            if (mode == 3 && basic == 0xc00 && periodic == 0) {
                set_phase_locked(BRIDGE_PHASE_STA_OFF, "scan_clear_switching_sta_off");
                break;
            }
            if (mode == 3 && periodic != 0 && periodic != 5) {
                if (!g_last_action_ms || now - g_last_action_ms >= 1200) {
                    g_last_action_ms = now;
                    g_action_attempts++;
                    if (g_action_attempts == 1 && fn_WDMS_WiFiPassiveScan_Req) {
                        call_wdms_scan_stop = true;
                        set_detail_locked("stopping_periodic_scan_via_wdms");
                    } else {
                        request_wifia_cmd_locked(WIFIA_CMD_PASSIVE_SCAN_OFF);
                        set_detail_locked("stopping_periodic_scan_via_comctl");
                        do_wifia_wake = true;
                    }
                }
            } else if (mode == 3 && basic != 0xc00) {
                if (now - g_phase_entered_ms > 1500 &&
                    (!g_last_action_ms || now - g_last_action_ms >= 1500) &&
                    g_action_attempts < 2) {
                    request_wifia_cmd_locked(WIFIA_CMD_AP_CON_CANCEL);
                    set_detail_locked("cancelling_inflight_station_connect");
                    do_wifia_wake = true;
                }
            }
            if (now - g_phase_entered_ms > 8000) {
                set_phase_locked(BRIDGE_PHASE_ERROR, "timeout_quiescing_periodic_scan");
                atomic_store(&g_freeze_station, false);
            }
            break;

        case BRIDGE_PHASE_DISCONNECT:
            if (g_stop_requested) {
                set_phase_locked(BRIDGE_PHASE_STA_ON, "cancelled_during_disconnect");
                break;
            }
            if (!have_wcm)
                break;
            if (mode == 2 && basic == 0xa00) {
                set_phase_locked(BRIDGE_PHASE_VIF_ADDING, "already_sta_off");
                break;
            }
            if (mode == 3 && basic == 0xc00) {
                if (periodic != 0)
                    set_phase_locked(BRIDGE_PHASE_STOP_SCAN, "disconnected_stopping_scan");
                else
                    set_phase_locked(BRIDGE_PHASE_STA_OFF, "disconnected_switching_sta_off");
                break;
            }
            if (mode == 4 && basic == 0xf00) {
                if (!g_last_action_ms || now - g_last_action_ms >= 1500) {
                    g_last_action_ms = now;
                    g_action_attempts++;
                    if (g_action_attempts == 1 && fn_WDMS_WiFiDisconnectAP_Req) {
                        call_wdms_discon = true;
                        set_detail_locked("disconnecting_station_via_wdms");
                    } else {
                        request_wifia_cmd_locked(WIFIA_CMD_AP_DISCONNECT);
                        set_detail_locked("disconnecting_station_via_comctl");
                        do_wifia_wake = true;
                    }
                }
            }
            if (now - g_phase_entered_ms > 8000) {
                set_phase_locked(BRIDGE_PHASE_ERROR, "timeout_disconnecting_station");
                atomic_store(&g_freeze_station, false);
            }
            break;

        case BRIDGE_PHASE_STA_OFF:
            if (g_stop_requested) {
                set_phase_locked(BRIDGE_PHASE_STA_ON, "cancelled_before_sta_off");
                break;
            }
            if (!have_wcm)
                break;
            if (mode == 2 && basic == 0xa00) {
                set_phase_locked(BRIDGE_PHASE_VIF_ADDING, "sta_off_confirmed");
                break;
            }
            if (mode == 3 && periodic != 0) {
                set_phase_locked(BRIDGE_PHASE_STOP_SCAN, "periodic_scan_reappeared");
                break;
            }
            if (mode == 3 && basic == 0xc00 && periodic == 0) {
                if (g_pending_wifia_cmd == WIFIA_CMD_NONE &&
                    (!g_last_action_ms || now - g_last_action_ms >= 1000) &&
                    g_action_attempts < 4) {
                    request_wifia_cmd_locked(WIFIA_CMD_STA_OFF);
                    set_detail_locked("sending_comctl_sta_off");
                    do_wifia_wake = true;
                }
            }
            if (now - g_phase_entered_ms > 6000) {
                set_phase_locked(BRIDGE_PHASE_ERROR, "timeout_waiting_for_sta_off");
                atomic_store(&g_freeze_station, false);
            }
            break;

        case BRIDGE_PHASE_VIF_ADDING:
            if (g_stop_requested && g_csr_inflight == CSR_INFLIGHT_NONE && !g_vif_added) {
                set_phase_locked(BRIDGE_PHASE_STA_ON, "cancelled_before_vif_add");
                break;
            }
            if (!g_vif_added && g_csr_inflight == CSR_INFLIGHT_NONE &&
                g_pending_csr_cmd.op == CSR_CMD_NONE && g_action_attempts == 0) {
                g_action_attempts = 1;
                g_last_action_ms = now;
                g_pending_csr_cmd =
                    (struct csr_task_cmd){.op = CSR_CMD_VIF_ADD, .generation = g_generation};
                do_csr_wake = true;
                set_detail_locked("queuing_sme_iface_add");
            }
            if (now - g_phase_entered_ms > 8000) {
                /* Missing InterfaceAddCfm: mark tainted so a late AddCfm cannot collide */
                g_vif_tainted = true;
                set_phase_locked(BRIDGE_PHASE_ERROR, "timeout_waiting_for_sme_iface_add_cfm");
            }
            break;

        case BRIDGE_PHASE_AP_STARTING:
            if (g_stop_requested && g_csr_inflight == CSR_INFLIGHT_NONE && !g_nme_ap_live) {
                if (g_vif_added) {
                    set_phase_locked(BRIDGE_PHASE_VIF_DELETING, "cancelled_before_nme_ap_send");
                } else {
                    set_phase_locked(BRIDGE_PHASE_STA_ON, "cancelled_before_nme_ap_send");
                }
                break;
            }
            if (!g_nme_ap_live && g_vif_added && g_nme_vif_ready &&
                g_csr_inflight == CSR_INFLIGHT_NONE && g_pending_csr_cmd.op == CSR_CMD_NONE &&
                g_action_attempts == 0) {
                g_action_attempts = 1;
                g_last_action_ms = now;
                g_pending_csr_cmd = (struct csr_task_cmd){.op = CSR_CMD_AP_START,
                                                          .generation = g_generation,
                                                          .tag = g_ap_tag,
                                                          .channel = g_eff_channel,
                                                          .max_clients = g_max_clients};
                memcpy(g_pending_csr_cmd.ssid, g_ssid, sizeof g_ssid);
                memcpy(g_pending_csr_cmd.passphrase, g_passphrase, sizeof g_passphrase);
                do_csr_wake = true;
                set_detail_locked("queuing_nme_ap_start tag=%u ch=%u", (unsigned)g_ap_tag,
                                  (unsigned)g_eff_channel);
            }
            if (now - g_phase_entered_ms > 10000) {
                if (g_nme_ap_live && g_csr_inflight == CSR_INFLIGHT_NONE) {
                    g_rearm_blocked = true;
                    lower.failed = true;
                    begin_abort_to_error_locked("timeout_waiting_for_beacon_or_eapol");
                } else {
                    lower_hold_locked("timeout_waiting_for_nme_ap_start_cfm");
                }
            }
            break;

        case BRIDGE_PHASE_AP_READY:
            if (g_stop_requested) {
                set_phase_locked(BRIDGE_PHASE_AP_STOPPING, "stopping_nme_ap");
            }
            break;

        case BRIDGE_PHASE_AP_STOPPING:
            if (!g_nme_ap_live && g_csr_inflight == CSR_INFLIGHT_NONE) {
                if (g_vif_added) {
                    set_phase_locked(BRIDGE_PHASE_VIF_DELETING, "ap_not_live_deleting_vif");
                } else {
                    set_phase_locked(BRIDGE_PHASE_STA_ON, "ap_not_live_restoring_sta");
                }
                break;
            }
            if (g_nme_ap_live && !lower.stop_confirmed && g_csr_inflight == CSR_INFLIGHT_NONE &&
                g_pending_csr_cmd.op == CSR_CMD_NONE && g_action_attempts == 0) {
                g_action_attempts = 1;
                g_last_action_ms = now;
                g_pending_csr_cmd = (struct csr_task_cmd){
                    .op = CSR_CMD_AP_STOP, .generation = g_generation, .tag = g_ap_tag};
                do_csr_wake = true;
                set_detail_locked("queuing_nme_ap_stop tag=%u", (unsigned)g_ap_tag);
            }
            if (now - g_phase_entered_ms > 8000) {
                if (lower.stop_confirmed) {
                    lower_hold_locked("timeout_waiting_for_lower_cleanup");
                } else {
                    lower_hold_locked("timeout_waiting_for_nme_ap_stop_cfm");
                }
            }
            break;

        case BRIDGE_PHASE_VIF_DELETING:
            if (!g_vif_added && g_csr_inflight == CSR_INFLIGHT_NONE) {
                set_phase_locked(BRIDGE_PHASE_STA_ON, "vif_not_present_restoring_sta");
                break;
            }
            if (g_vif_added && g_csr_inflight == CSR_INFLIGHT_NONE &&
                g_pending_csr_cmd.op == CSR_CMD_NONE && g_action_attempts == 0) {
                g_action_attempts = 1;
                g_last_action_ms = now;
                g_pending_csr_cmd = (struct csr_task_cmd){
                    .op = CSR_CMD_VIF_DEL, .generation = g_generation, .tag = g_ap_tag};
                do_csr_wake = true;
                set_detail_locked("queuing_sme_iface_del tag=%u", (unsigned)g_ap_tag);
            }
            if (now - g_phase_entered_ms > 8000) {
                /* Fail closed: never restore StaOn while secondary VIF deletion is unconfirmed */
                bridge_log(
                    "ERROR: timeout waiting for SME_INTERFACE_DEL_CFM tag=%u; holding StaOff",
                    (unsigned)g_ap_tag);
                g_vif_tainted = true;
                set_phase_locked(BRIDGE_PHASE_ERROR, "timeout_waiting_for_sme_iface_del_cfm");
            }
            break;

        case BRIDGE_PHASE_STA_ON: {
            bool want_sta = g_force_sta_on || (g_prior_mode >= 3);
            if (!want_sta) {
                /* Mode 2 has a live router with station disabled. Only mode 1
             * needs the separate power-down request. No scan kick on either. */
                if (have_wcm && mode == g_prior_mode &&
                    ((mode == 1 && basic == 0x400) || (mode == 2 && basic == 0xa00))) {
                    finish_restore_locked(mode == 1 ? "restored_router_off" : "restored_sta_off",
                                          false, true);
                } else if (now - g_phase_entered_ms > 6000) {
                    finish_restore_locked("off_restore_unconfirmed", false, false);
                } else if (have_wcm && g_prior_mode == 1 && mode == 2 && basic == 0xa00 &&
                           !g_vif_added && !g_vif_tainted && !g_nme_ap_live && !g_csr_inflight &&
                           !g_action_attempts) {
                    request_wifia_cmd_locked(WIFIA_CMD_SWITCH_OFF);
                    set_detail_locked("waiting_router_off");
                    do_wifia_wake = true;
                }
                break;
            }
            if (mode == 3 && basic == 0xc00) {
                finish_restore_locked("station_restored_autoconnect_kicked", true, true);
                do_wificm_wake = true;
                break;
            }
            if (mode == 4 && basic == 0xf00) {
                finish_restore_locked("station_already_associated", false, true);
                break;
            }
            if (mode == 2 && basic == 0xa00) {
                if (g_pending_wifia_cmd == WIFIA_CMD_NONE &&
                    (!g_last_action_ms || now - g_last_action_ms >= 1000) &&
                    g_action_attempts < 4) {
                    request_wifia_cmd_locked(WIFIA_CMD_STA_ON);
                    set_detail_locked("sending_comctl_sta_on");
                    do_wifia_wake = true;
                }
            }
            if (now - g_phase_entered_ms > 6000) {
                bridge_log("WARN: StaOn confirmation timeout (mode=%u basic=0x%x); unfreezing",
                           mode, basic);
                finish_restore_locked("sta_on_timeout_unfrozen", true, false);
                do_wificm_wake = true;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_lock);

    if (call_wdms_scan_stop && fn_WDMS_WiFiPassiveScan_Req) {
        g_internal_station_call = true;
        int rc = fn_WDMS_WiFiPassiveScan_Req(8);
        g_internal_station_call = false;
        bridge_log("WDMS_WiFiPassiveScan_Req(8) -> rc=%d", rc);
        if (rc != 0) {
            pthread_mutex_lock(&g_lock);
            request_wifia_cmd_locked(WIFIA_CMD_PASSIVE_SCAN_OFF);
            pthread_mutex_unlock(&g_lock);
            do_wifia_wake = true;
        }
    }
    if (call_wdms_discon && fn_WDMS_WiFiDisconnectAP_Req) {
        g_internal_station_call = true;
        int rc = fn_WDMS_WiFiDisconnectAP_Req(5);
        g_internal_station_call = false;
        bridge_log("WDMS_WiFiDisconnectAP_Req(5) -> rc=%d", rc);
        if (rc != 0) {
            pthread_mutex_lock(&g_lock);
            request_wifia_cmd_locked(WIFIA_CMD_AP_DISCONNECT);
            pthread_mutex_unlock(&g_lock);
            do_wifia_wake = true;
        }
    }
    if (do_wifia_wake)
        wake_wifia();
    if (do_csr_wake)
        wake_csr();
    if (do_wificm_wake)
        wake_wificm();
}

/* ---------------- Unix Domain Socket IPC Server (for root daemon) ------- */

static bool recovery_hold;
static bool can_start_locked(void)
{
    if (recovery_hold)
        return false;
    if (g_phase != BRIDGE_PHASE_IDLE || g_rearm_blocked || g_vif_added || g_vif_tainted ||
        g_nme_ap_live || g_nme_vif_ready || g_csr_inflight != CSR_INFLIGHT_NONE ||
        g_pending_csr_cmd.op || g_pending_wifia_cmd != WIFIA_CMD_NONE ||
        atomic_load(&g_freeze_station) || !g_scheduler_ready || !channel_abi ||
        !atomic_load(&sme_context) || !g_wcm_ctl_ctx || !nme_lower_available())
        return false;
    if (!g_generation)
        return nme_lower_first_ap_unused();
    return g_sessions_completed && g_deleted_confirmed && !g_pending_wificm_kick &&
           nme_lower_can_reuse();
}

static void fill_status_locked(simple_bridge_rep *rep)
{
    memset(rep, 0, sizeof *rep);
    rep->magic = SIMPLE_BRIDGE_MAGIC;
    rep->version = SIMPLE_BRIDGE_VER;
    rep->accepted = 1;
    rep->phase = (uint32_t)g_phase;
    rep->generation = g_generation;
    rep->wcm_ctl_ready =
        read_wcm_state_locked(&rep->wcm_mode, &rep->wcm_basic, &rep->wcm_periodic) ? 1 : 0;
    rep->prior_mode = g_prior_mode;
    rep->csr_status = g_last_csr_status;
    rep->sme_status = g_last_sme_status;
    rep->ap_queue = g_ap_queue;
    rep->ap_tag = g_ap_tag;
    memcpy(rep->ap_mac, g_ap_mac, sizeof rep->ap_mac);
    rep->vif_added = g_vif_added ? 1 : 0;
    rep->nme_vif_ready = g_nme_vif_ready ? 1 : 0;
    rep->vif_tainted = g_vif_tainted ? 1 : 0;
    rep->mib_errors = g_last_mib_errors;
    rep->scheduler_ready = g_scheduler_ready ? 1 : 0;
    rep->wifia_ready = g_wifia_seen ? 1 : 0;
    rep->wificm_ready = g_wificm_seen ? 1 : 0;
    rep->requested_channel = g_req_channel;
    rep->effective_channel = g_eff_channel;
    rep->channel_fallback = g_channel_fallback;
    rep->ap_freeze_active = atomic_load(&g_freeze_station) ? 1 : 0;
    rep->sessions_completed = g_sessions_completed;
    rep->can_start = can_start_locked();
    rep->reuse_blocked = g_rearm_blocked;
    memcpy(rep->ssid, g_ssid, sizeof rep->ssid);
    memcpy(rep->detail, g_detail, sizeof rep->detail);
}

static bool valid_peer(int fd)
{
    struct ucred cred = {0};
    socklen_t len = sizeof cred;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) || len != sizeof cred)
        return false;
    return cred.uid == 0;
}

static void handle_ipc_request(const simple_bridge_req *req, simple_bridge_rep *rep)
{
    /* Settle any completed asynchronous WIFIA/CSR state transition first */
    step_state_machine();
    pthread_mutex_lock(&g_lock);
    if (req->op == BRIDGE_OP_STATUS) {
        fill_status_locked(rep);
        bool probe = g_phase == BRIDGE_PHASE_IDLE && !g_rearm_blocked && !g_sessions_completed &&
                     !g_vif_added && !g_vif_tainted;
        char prior[sizeof rep->detail];
        memcpy(prior, rep->detail, sizeof prior);
        pthread_mutex_unlock(&g_lock);
        /* Only annotate the reply. Do not bind, reserve a session or hold
         * the AP lock during file I/O. Revalidate the file at actual bind. */
        if (probe)
            snprintf(rep->detail, sizeof rep->detail, "%.56s phone_ref=%s", prior,
                     nme_lower_reference_probe());
        return;
    }

    if (req->op == BRIDGE_OP_START) {
        size_t slen = strnlen(req->ssid, 32);
        size_t plen = strnlen(req->passphrase, 63);
        bool valid = valid_radio_ids(&req->ids) && channel_abi && atomic_load(&sme_context) &&
                     req->channel == AP_CH && req->generation != 0 && slen >= 1 && slen <= 32 &&
                     plen >= 8 && plen <= 63 && g_scheduler_ready && g_wcm_ctl_ctx != NULL;
        bool idle_or_recoverable = can_start_locked() && req->generation != g_generation;
        if (!valid || !idle_or_recoverable) {
            fill_status_locked(rep);
            rep->accepted = 0;
            pthread_mutex_unlock(&g_lock);
            return;
        }

        uint32_t mode = 0, basic = 0, periodic = 0;
        if (!read_wcm_state_locked(&mode, &basic, &periodic) ||
            !((mode == 1 && basic == 0x400) || (mode == 2 && basic == 0xa00) || mode == 3 ||
              mode == 4)) {
            fill_status_locked(rep);
            rep->accepted = 0;
            pthread_mutex_unlock(&g_lock);
            return;
        }
        channel_proof = 0;
        g_deleted_confirmed = false;
        g_generation = req->generation;
        g_prior_mode = mode;
        g_radio_ids = req->ids;
        id_compare(req->ids.bt);
        g_req_channel = req->channel;
        g_eff_channel = req->channel;
        g_channel_fallback = 0;
        g_max_clients = (req->max_clients >= 1 && req->max_clients <= 8) ? req->max_clients : 2;
        g_force_sta_on = req->force_sta_on ? 1 : 0;
        memset(g_ssid, 0, sizeof g_ssid);
        memset(g_passphrase, 0, sizeof g_passphrase);
        memcpy(g_ssid, req->ssid, slen);
        memcpy(g_passphrase, req->passphrase, plen);
        g_stop_requested = false;
        g_aborting_to_error = false;
        g_abort_error_detail[0] = 0;
        g_last_csr_status = 0;
        g_last_sme_status = 0;
        g_last_mib_errors = 0;
        g_ap_tag = UINT16_MAX;
        memset(g_ap_mac, 0, sizeof g_ap_mac);
        memset(&lower, 0, sizeof lower);
        g_pending_wifia_cmd = WIFIA_CMD_NONE;
        memset(&g_pending_csr_cmd, 0, sizeof g_pending_csr_cmd);

        atomic_store(&g_freeze_station, true);
        if (mode == 2 && basic == 0xa00) {
            set_phase_locked(BRIDGE_PHASE_VIF_ADDING, "start_from_sta_off");
        } else if (mode == 1) {
            set_phase_locked(BRIDGE_PHASE_WAIT_ROUTER, "start_from_router_off");
        } else if (mode == 4) {
            set_phase_locked(BRIDGE_PHASE_DISCONNECT, "start_from_associated_sta");
        } else {
            set_phase_locked(BRIDGE_PHASE_STOP_SCAN, "start_from_idle_or_scanning_sta");
        }
        fill_status_locked(rep);
        rep->accepted = 1;
        pthread_mutex_unlock(&g_lock);
        bridge_log("AP START accepted gen=%llu ch=%u prior_mode=%u basic=0x%x periodic=%u",
                   (unsigned long long)req->generation, (unsigned)req->channel, mode, basic,
                   periodic);
        step_state_machine();
        return;
    }

    if (req->op == BRIDGE_OP_STOP) {
        if (g_phase == BRIDGE_PHASE_IDLE || g_phase == BRIDGE_PHASE_UNINIT) {
            atomic_store(&g_freeze_station, false);
            fill_status_locked(rep);
            rep->accepted = 1;
            pthread_mutex_unlock(&g_lock);
            return;
        }
        if (g_phase == BRIDGE_PHASE_ERROR) {
            if (!g_nme_ap_live && !g_vif_added && !g_vif_tainted &&
                g_csr_inflight == CSR_INFLIGHT_NONE) {
                if (atomic_load(&g_freeze_station)) {
                    g_aborting_to_error = false;
                    set_phase_locked(BRIDGE_PHASE_STA_ON, "recovering_from_clean_error_to_sta");
                }
                rep->accepted = 1;
            } else {
                /* VIF or CSR request is still tainted/unretired; refuse blind StaOn */
                fill_status_locked(rep);
                rep->accepted = 0;
                pthread_mutex_unlock(&g_lock);
                return;
            }
        } else {
            g_stop_requested = true;
        }
        fill_status_locked(rep);
        rep->accepted = 1;
        pthread_mutex_unlock(&g_lock);
        bridge_log("AP STOP requested (phase=%s)", simple_bridge_phase_name(rep->phase));
        step_state_machine();
        return;
    }

    fill_status_locked(rep);
    rep->accepted = 0;
    pthread_mutex_unlock(&g_lock);
}

static void *ipc_server_thread(void *unused)
{
    (void)unused;
    const char *sock_name = SIMPLE_BRIDGE_SOCKET;

    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    size_t nlen = strnlen(sock_name, sizeof addr.sun_path - 2);
    memcpy(addr.sun_path + 1, sock_name, nlen);
    socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + nlen);

    int listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&addr, alen) || listen(listener, 2)) {
        bridge_log("ERROR: bridge IPC bind failed errno=%d", errno);
        if (listener >= 0)
            close(listener);
        return NULL;
    }
    bridge_log("BT sites=%d", iap_direct_pc != 0);
    bridge_log("bridge IPC listening on @%s", sock_name);

    int client = -1;
    for (;;) {
        step_state_machine();
        bt_flush();

        struct pollfd fds[2] = {{.fd = listener, .events = POLLIN},
                                {.fd = client, .events = POLLIN | POLLHUP | POLLERR}};
        int rc = poll(fds, client >= 0 ? 2 : 1, 50);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (fds[0].revents & POLLIN) {
            int cand = accept4(listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (cand >= 0) {
                if (!valid_peer(cand)) {
                    close(cand);
                } else {
                    if (client >= 0)
                        close(client);
                    client = cand;
                }
            }
        }

        if (client >= 0 && fds[1].revents) {
            simple_bridge_req req = {0};
            ssize_t got = recv(client, &req, sizeof req, MSG_DONTWAIT | MSG_TRUNC);
            if (got == (ssize_t)sizeof req && req.magic == SIMPLE_BRIDGE_MAGIC &&
                req.version == SIMPLE_BRIDGE_VER) {
                simple_bridge_rep rep = {0};
                handle_ipc_request(&req, &rep);
                secure_wipe(&req, sizeof req);
                (void)send(client, &rep, sizeof rep, MSG_NOSIGNAL | MSG_DONTWAIT);
            } else if (got == 0 ||
                       (got < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) ||
                       (fds[1].revents & (POLLHUP | POLLERR))) {
                close(client);
                client = -1;
                pthread_mutex_lock(&g_lock);
                if (g_phase != BRIDGE_PHASE_IDLE && g_phase != BRIDGE_PHASE_UNINIT &&
                    g_phase != BRIDGE_PHASE_ERROR && g_phase != BRIDGE_PHASE_AP_STOPPING &&
                    g_phase != BRIDGE_PHASE_VIF_DELETING && g_phase != BRIDGE_PHASE_STA_ON) {
                    bridge_log("IPC peer lost while phase=%s -> auto-stopping AP",
                               simple_bridge_phase_name(g_phase));
                    g_stop_requested = true;
                }
                pthread_mutex_unlock(&g_lock);
            }
        }
    }
    if (client >= 0)
        close(client);
    close(listener);
    return NULL;
}

static void start_server_once(void)
{
    pthread_t tid;
    if (pthread_create(&tid, NULL, ipc_server_thread, NULL) == 0) {
        pthread_detach(tid);
    }
}

/* ---------------- Exported Interpositions into proc_tel ----------------- */

__attribute__((visibility("default"))) void *CsrWifiNmeFsmInit(void *app_ctx, void *arg2)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!orig_CsrWifiNmeFsmInit)
        _exit(126);
    errno = saved;
    void *fsm = orig_CsrWifiNmeFsmInit(app_ctx, arg2);
    saved = errno;
    pthread_mutex_lock(&g_lock);
    g_nme_fsm_ctx = fsm;
    pthread_mutex_unlock(&g_lock);
    errno = saved;
    return fsm;
}

__attribute__((visibility("default"))) void CsrWifiNmeFsmDeinit(void *fsm)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    pthread_mutex_lock(&g_lock);
    if (g_nme_fsm_ctx == fsm)
        g_nme_fsm_ctx = NULL;
    pthread_mutex_unlock(&g_lock);
    if (orig_CsrWifiNmeFsmDeinit) {
        errno = saved;
        orig_CsrWifiNmeFsmDeinit(fsm);
        saved = errno;
    }
    errno = saved;
}

__attribute__((visibility("default"))) void CsrSchedTaskInit(void *scheduler)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!orig_CsrSchedTaskInit)
        _exit(126);
    errno = saved;
    orig_CsrSchedTaskInit(scheduler);
    saved = errno;
    CsrSchedRegisterTask(&g_ap_queue, ap_task_init, ap_task_deinit, ap_task_handler,
                         "GR86 Simple AP", scheduler, 0);
    pthread_once(&g_server_once, start_server_once);
    errno = saved;
}

#include "../recovery/tel.c"
__attribute__((visibility("default"))) void WCM_WIFI_CTL_Init(void **slot)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!orig_WCM_WIFI_CTL_Init)
        _exit(126);
    errno = saved;
    orig_WCM_WIFI_CTL_Init(slot);
    saved = errno;
    pthread_mutex_lock(&g_lock);
    g_wcm_ctl_ctx = slot ? *slot : NULL;
    pthread_mutex_unlock(&g_lock);
    if (slot && *slot)
        recovery_online(true);
    pthread_once(&g_server_once, start_server_once);
    errno = saved;
}

__attribute__((visibility("default"))) void WCM_WIFI_CTL_Deinit(void **slot)
{
    recovery_online(false);
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    pthread_mutex_lock(&g_lock);
    g_wcm_ctl_ctx = NULL;
    pthread_mutex_unlock(&g_lock);
    if (orig_WCM_WIFI_CTL_Deinit) {
        errno = saved;
        orig_WCM_WIFI_CTL_Deinit(slot);
        saved = errno;
    }
    errno = saved;
}

__attribute__((visibility("default"))) uint32_t WIFIA_ChkTimer(uint32_t *expired_index)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!orig_WIFIA_ChkTimer)
        _exit(126);
    errno = saved;
    uint32_t rc = orig_WIFIA_ChkTimer(expired_index);
    saved = errno;
    if (rc == 0) {
        execute_pending_wifia_on_thread();
    }
    errno = saved;
    return rc;
}

__attribute__((visibility("default"))) void WIFICM_MainTask(void)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!orig_WIFICM_MainTask)
        _exit(126);
    pthread_mutex_lock(&g_lock);
    g_wificm_seen = true;
    g_wificm_thread = pthread_self();
    pthread_mutex_unlock(&g_lock);
    errno = saved;
    orig_WIFICM_MainTask();
}

__attribute__((visibility("default"))) int WIFICM_ChkTimer(unsigned *index)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!orig_WIFICM_ChkTimer)
        _exit(126);
    errno = saved;
    int rc = orig_WIFICM_ChkTimer(index);
    saved = errno;
    if (rc == 0) {
        bool kick = false;
        pthread_mutex_lock(&g_lock);
        g_wificm_seen = true;
        if (g_pending_wificm_kick && !atomic_load(&g_freeze_station)) {
            g_pending_wificm_kick = false;
            kick = true;
        }
        pthread_mutex_unlock(&g_lock);
        if (kick && orig_WIFICM_PassiveScan_Interval) {
            bridge_log(
                "Kicking WIFICM_PassiveScan_Interval on WIFICM thread for station auto-connect");
            orig_WIFICM_PassiveScan_Interval();
        }
    }
    errno = saved;
    return rc;
}

__attribute__((visibility("default"))) void WIFICM_PassiveScan_Interval(void)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (atomic_load(&g_freeze_station)) {
        errno = saved;
        return;
    }
    if (orig_WIFICM_PassiveScan_Interval) {
        errno = saved;
        orig_WIFICM_PassiveScan_Interval();
        saved = errno;
    }
    errno = saved;
}

__attribute__((visibility("default"))) unsigned long
WCCM_WiFiCM_ApAutoConnect_Req(unsigned handle, void *cbs, unsigned *txn)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (atomic_load(&g_freeze_station) && !g_internal_station_call) {
        errno = saved;
        return 0;
    }
    unsigned long rc = orig_WCCM_ApAutoConnect ? orig_WCCM_ApAutoConnect(handle, cbs, txn) : 0;
    return rc;
}

__attribute__((visibility("default"))) unsigned long
WCCM_WiFiCM_ConnectAP_Req(unsigned handle, void *params, void *cbs, unsigned *txn)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (atomic_load(&g_freeze_station) && !g_internal_station_call) {
        errno = saved;
        return 0;
    }
    unsigned long rc = orig_WCCM_ConnectAP ? orig_WCCM_ConnectAP(handle, params, cbs, txn) : 0;
    return rc;
}

__attribute__((visibility("default"))) unsigned long
WCCM_WiFiCM_ActiveScan_Req(unsigned handle, void *cbs, unsigned *txn)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (atomic_load(&g_freeze_station) && !g_internal_station_call) {
        errno = saved;
        return 0;
    }
    unsigned long rc = orig_WCCM_ActiveScan ? orig_WCCM_ActiveScan(handle, cbs, txn) : 0;
    return rc;
}

__attribute__((visibility("default"))) unsigned long
WCCM_WiFiCM_PassiveScan_Req(unsigned handle, unsigned option, void *cbs, unsigned *txn)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    /* Allow option==1 (stop passive scan) even during freeze so scan teardown succeeds! */
    if (atomic_load(&g_freeze_station) && !g_internal_station_call && option != 1) {
        errno = saved;
        return 0;
    }
    unsigned long rc = orig_WCCM_PassiveScan ? orig_WCCM_PassiveScan(handle, option, cbs, txn) : 0;
    return rc;
}

/* PRCM remains entirely stock: no callbacks, acknowledgements or power events are synthesized. */
