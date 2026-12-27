/* Pinned A14 task completions. Only the scheduler examines WCM
 * state. A signal may prompt a recheck but cannot grant admission. */
#define CP_TASKS(X)                                                                                \
    X(GAP, 0x28c040)                                                                               \
    X(IAP, 0x2ad780)                                                                               \
    X(MAP, 0x2bb4e0)                                                                               \
    X(PBAP, 0x2dbef0) X(AVP, 0x2529a0) X(HFP, 0x2a8610) X(SPP, 0x2e8fe0) X(DUN, 0x26b7c0)          \
        X(OPPC, 0x2d54b0) X(OPPS, 0x2d8d20)
#define CP_DECLARE(task, off) static void (*native_##task)(void **);
CP_TASKS(CP_DECLARE)
#undef CP_DECLARE
static uint8_t *cp_gap, *cp_common, **cp_map, **cp_map_data;
static uint8_t (*cp_map_busy)(void);
static void (*cp_cancel_native)(void *), (*cp_disconnect_native)(void *);
static bool cp_retry_resolve(uintptr_t base)
{
    bool ok = true;
#define CP_LOOKUP(task, off)                                                                       \
    native_##task = dlsym(RTLD_NEXT, "WCM_" #task "_Handler");                                     \
    ok = ok && (uintptr_t)native_##task == base + off;
    CP_TASKS(CP_LOOKUP)
#undef CP_LOOKUP
    cp_gap = dlsym(RTLD_NEXT, "g_wcm_gap_info");
    cp_common = dlsym(RTLD_NEXT, "g_wcm_cmn_info");
    cp_map = dlsym(RTLD_NEXT, "G_WCM_MAP");
    cp_map_data = dlsym(RTLD_NEXT, "G_instData");
    cp_map_busy = dlsym(RTLD_NEXT, "wcm_map_IsSDPSearchStatus");
    cp_cancel_native = dlsym(RTLD_NEXT, "wcm_iap_Req_Iap_Cancel_Conn");
    cp_disconnect_native = dlsym(RTLD_NEXT, "wcm_iap_Req_Iap_Disconnect");
    return ok && (uintptr_t)cp_map == base + 0x853a50 &&
           (uintptr_t)cp_map_data == base + 0x8600b8 && (uintptr_t)cp_gap == base + 0x85c880 &&
           (uintptr_t)cp_common == base + 0x85c750 && (uintptr_t)cp_map_busy == base + 0x2b5f50 &&
           (uintptr_t)cp_cancel_native == base + 0x2acd20 &&
           (uintptr_t)cp_disconnect_native == base + 0x2abf50;
}
enum {
    RETRY_BUSY = 1,
    RETRY_INITIALIZING,
    RETRY_RESUME,
    RETRY_CANCEL,
    RETRY_LINK_GONE,
    RETRY_TAKEN
};
static void cp_retry_note(unsigned code)
{
    cp_note(0x26500 + code, 0);
}
static atomic_bool cp_wait_signal;
static _Thread_local uint16_t cp_response;

/* Same admission fields read by wcm_iap_Req_Iap_Connect. Only native
 * 10a/10b (registration/operation busy) can arm a busy transition.
 * Any other denial, including an occupied service slot, is terminal. */
/* Native MAP status reads both task pointers during startup. */
static bool cp_map_available(void)
{
    return *cp_map && ((*cp_map)[12] != 4 || *cp_map_data);
}
static bool cp_factory_busy(void)
{
    for (unsigned i = 1; i <= 9; i++)
        if (i != 7 && cp_gap[i])
            return true;
    for (unsigned i = 0; i < 16; i++)
        if (cp_common[i])
            return true;
    return !cp_map_available() || cp_map_busy() != 0;
}
