/* TG1CMM160 only. Included by csr_nme_bridge.c. The class-0 path of
 * CsrWifiSmeRegDomGetConnectionChannelInfo uses width and twice-MHz as keys.
 * Factory HCF PSID 0x13b3 is 0x002c (20 MHz only), while SME default 0x8023 is
 * 0x007e; strip 40 MHz / Greenfield bits (0x52) and clear Basic HT-MCS Set
 * (ht_op+7..22) only on the private secondary AP VIF record, never touching
 * the regulatory table, lookup output or tag 0. */
enum { AP_CH = 6, AP_WIDTH = 20, AP_HALF_MHZ = 4874, AP_HT_20MHZ_CLEAR = 0x52 };
typedef uint64_t (*channel_fn)(void *, unsigned, unsigned, unsigned);
typedef uintptr_t (*bss_fn)(void *, const uint8_t *, void *, void *, void *, void *,
                            const uint8_t *, unsigned);
typedef void (*ht_op_fn)(void *, const void *, unsigned, uint8_t *, uint8_t *);
typedef uint32_t (*scan_list_fn)(void *, uint16_t, const uint16_t *, const void *, uint8_t);
static uint8_t *(*stock_country_ie)(void *, uint16_t, uint8_t **, uint16_t *, uint8_t, uint8_t);
static channel_fn stock_lookup;
static bss_fn stock_bss;
static ht_op_fn stock_ht_op;
static scan_list_fn stock_scan_list;
static void *(*stock_sme_init)(void *, void *);
static void (*stock_sme_deinit)(void *);
static uint8_t *(*stock_iface)(void *, uint16_t);
static uint16_t (*stock_get_vif_idx)(void *, uint16_t);
static uint16_t (*stock_get_iface_tag)(void *, uint16_t);
static uintptr_t vendor_base;
static bool channel_abi;
static _Atomic(void *) sme_context;
static uint64_t channel_proof; /* g_lock, generation whose BSS lookup succeeded */

struct bss_scope {
    void *context;
    uint64_t generation;
    uint16_t tag;
    bool after_scan;
    bool scan_list;
};
struct template_binding {
    uint64_t generation;
    const void *object;
    uint16_t length;
    uint8_t kind;
    struct ap_radio_ids ids;
    uint8_t mac[6];
};
static _Thread_local struct {
    struct bss_scope bss;
    struct template_binding ad;
} local __attribute__((tls_model("initial-exec")));

#define CHANNEL_EXPORT __attribute__((visibility("default"), noinline))
CHANNEL_EXPORT uint64_t CsrWifiSmeRegDomGetConnectionChannelInfo(void *, unsigned, unsigned,
                                                                 unsigned);
CHANNEL_EXPORT uintptr_t csr_wifi_peer_msg_prepare_bssParams_dataRef(void *, const uint8_t *,
                                                                     void *, void *, void *, void *,
                                                                     const uint8_t *, unsigned);
CHANNEL_EXPORT void csr_wifi_sme_prepare_htOperationField(void *, const void *, unsigned, uint8_t *,
                                                          uint8_t *);
CHANNEL_EXPORT uint32_t CsrWifiSmeScanUtilsChannelListDataRefCreate(void *, uint16_t,
                                                                    const uint16_t *, const void *,
                                                                    uint8_t);
CHANNEL_EXPORT uint8_t *create_country_ie_from_active_list(void *, uint16_t, uint8_t **, uint16_t *,
                                                           uint8_t, uint8_t);
#include "carplay_advert.inc"
static void channel_resolve(void)
{
    stock_country_ie = dlsym(RTLD_NEXT, "create_country_ie_from_active_list");
    stock_lookup = dlsym(RTLD_NEXT, "CsrWifiSmeRegDomGetConnectionChannelInfo");
    stock_bss = dlsym(RTLD_NEXT, "csr_wifi_peer_msg_prepare_bssParams_dataRef");
    stock_ht_op = dlsym(RTLD_NEXT, "csr_wifi_sme_prepare_htOperationField");
    stock_scan_list = dlsym(RTLD_NEXT, "CsrWifiSmeScanUtilsChannelListDataRefCreate");
    stock_sme_init = dlsym(RTLD_NEXT, "CsrWifiSmeFsmInit");
    stock_sme_deinit = dlsym(RTLD_NEXT, "CsrWifiSmeFsmDeinit");
    stock_iface = dlsym(RTLD_NEXT, "CsrWifiSmeMib2InterfaceConfigGet");
    stock_get_vif_idx = dlsym(RTLD_NEXT, "CsrWifiSmeGetVifIndex");
    stock_get_iface_tag = dlsym(RTLD_NEXT, "CsrWifiSmeGetInterfaceTag");
    Dl_info info;
    if (!stock_lookup || !dladdr((void *)stock_lookup, &info) || !info.dli_fbase)
        return;
    vendor_base = (uintptr_t)info.dli_fbase;
    channel_abi = resolve_advert() && (uintptr_t)stock_country_ie == vendor_base + 0x215e00 &&
                  dlsym(RTLD_DEFAULT, "create_country_ie_from_active_list") ==
                      (void *)create_country_ie_from_active_list &&
                  (uintptr_t)stock_lookup == vendor_base + 0x213d80 &&
                  (uintptr_t)stock_bss == vendor_base + 0x1e0b10 &&
                  (uintptr_t)stock_ht_op == vendor_base + 0x1e2320 &&
                  (uintptr_t)stock_scan_list == vendor_base + 0x220cc0 &&
                  (uintptr_t)stock_iface == vendor_base + 0x2018e0 &&
                  (uintptr_t)stock_sme_init == vendor_base + 0x2279c0 &&
                  (uintptr_t)stock_sme_deinit == vendor_base + 0x227b40 &&
                  dlsym(RTLD_DEFAULT, "CsrWifiSmeRegDomGetConnectionChannelInfo") ==
                      (void *)CsrWifiSmeRegDomGetConnectionChannelInfo &&
                  dlsym(RTLD_DEFAULT, "csr_wifi_peer_msg_prepare_bssParams_dataRef") ==
                      (void *)csr_wifi_peer_msg_prepare_bssParams_dataRef &&
                  dlsym(RTLD_DEFAULT, "csr_wifi_sme_prepare_htOperationField") ==
                      (void *)csr_wifi_sme_prepare_htOperationField &&
                  dlsym(RTLD_DEFAULT, "CsrWifiSmeScanUtilsChannelListDataRefCreate") ==
                      (void *)CsrWifiSmeScanUtilsChannelListDataRefCreate;
}
CHANNEL_EXPORT void *CsrWifiSmeFsmInit(void *app, void *arg)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!stock_sme_init)
        _exit(126);
    errno = saved;
    void *ctx = stock_sme_init(app, arg);
    atomic_store(&sme_context, ctx);
    return ctx;
}
CHANNEL_EXPORT void CsrWifiSmeFsmDeinit(void *ctx)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!stock_sme_deinit)
        _exit(126);
    void *expected = ctx;
    atomic_compare_exchange_strong(&sme_context, &expected, NULL);
    errno = saved;
    stock_sme_deinit(ctx);
}
static uint16_t field16(const uint8_t *p)
{
    uint16_t v;
    memcpy(&v, p, sizeof v);
    return v;
}
static bool valid_channel_info(uint64_t v)
{
    /* Width includes flags. Accept only factory 20 MHz, non-DFS, channel 6.
     * The high byte is a signed power ceiling. Never increase a lower limit. */
    int power = (int8_t)(v >> 40);
    return (uint16_t)v == AP_HALF_MHZ && (uint16_t)(v >> 16) == AP_WIDTH && power > 0 &&
           power <= 20;
}
static bool is_secondary(const uint8_t *iface, uint16_t tag, const uint8_t mac[6])
{
    return iface && (tag == 1 || tag == 2) && field16(iface + 0x18) == tag && (mac[0] & 3) == 2 &&
           !memcmp(iface + 0x5f, mac, 6);
}
/* The factory country is a global MIB. Change only the two display bytes
 * in a newly allocated AP element with the exact factory channel triplet. */
CHANNEL_EXPORT uint8_t *create_country_ie_from_active_list(void *ctx, uint16_t tag, uint8_t **out,
                                                           uint16_t *len, uint8_t band,
                                                           uint8_t is_ap)
{
    int saved = errno;
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!stock_country_ie)
        _exit(126);
    errno = saved;
    uint8_t *ret = stock_country_ie(ctx, tag, out, len, band, is_ap);
    saved = errno;
    static const uint8_t factory[] = {7, 6, '0', '0', ' ', 1, 11, 20};
    uintptr_t site = caller - vendor_base;
    bool template_site =
        site == 0x1df563 || site == 0x1e007a || site == 0x1dd9d1 || site == 0x1de24f;
    if (template_site)
        local.ad = (struct template_binding){0};
    if (channel_abi && ctx && ctx == atomic_load(&sme_context) && tag == 2 && band == 1 &&
        is_ap == 1 && out && len && ret && ret == *out && *len == sizeof factory &&
        !memcmp(ret, factory, sizeof factory) && template_site) {
        const uint8_t *iface = stock_iface(ctx, tag);
        if (iface && iface != stock_iface(ctx, 0) && iface != stock_iface(ctx, 0xffff)) {
            pthread_mutex_lock(&g_lock);
            bool owned =
                (g_phase == BRIDGE_PHASE_AP_STARTING || g_phase == BRIDGE_PHASE_AP_READY) &&
                g_vif_added && g_nme_vif_ready && g_generation && tag == g_ap_tag &&
                g_eff_channel == AP_CH && is_secondary(iface, tag, g_ap_mac) &&
                field16(iface + 0x34) == AP_CH;
            if (owned) {
                ret[2] = 'U';
                ret[3] = 'S';
                if (valid_radio_ids(&g_radio_ids)) {
                    local.ad.generation = g_generation;
                    local.ad.kind = site == 0x1e007a   ? 1
                                    : site == 0x1df563 ? 2
                                    : site == 0x1dd9d1 ? 3
                                                       : 4;
                    local.ad.ids = g_radio_ids;
                    memcpy(local.ad.mac, g_ap_mac, 6);
                }
            }
            pthread_mutex_unlock(&g_lock);
            if (owned)
                bridge_log("country tag=%u len=%u fixed=00->US", tag, *len);
        }
    }
    errno = saved;
    return ret;
}
/* Called only by our CSR task, in the same scheduler segment as SME, after
 * AddCfm and NME registration. Use the original lookup on the active table. */
static __attribute__((noinline)) bool channel_preflight(uint16_t tag, const uint8_t mac[6])
{
    void *ctx = atomic_load(&sme_context);
    if (!channel_abi || !ctx || CSR_WIFI_SME_IFACEQUEUE >= 0x800 || CsrSchedTaskQueueGet() >= 0x800)
        return false;
    uint8_t *iface = stock_iface(ctx, tag);
    if (!is_secondary(iface, tag, mac) || iface == stock_iface(ctx, 0) ||
        iface == stock_iface(ctx, 0xffff))
        return false;
    uint64_t info = stock_lookup(ctx, AP_CH, AP_WIDTH, AP_HALF_MHZ);
    bool ok = valid_channel_info(info);
    uint8_t old_ht = iface[0x1a4];
    if (ok)
        iface[0x1a4] = (uint8_t)(old_ht & ~AP_HT_20MHZ_CLEAR);
    bridge_log("preflight tag=%u old803a=%04x phy=%02x rates=%u mcs0=%02x htcap=%02x->%02x "
               "lookup=%012llx",
               tag, field16(iface + 0x34), iface[0x136], iface[0x13e], iface[0x1ac], old_ht,
               iface[0x1a4], (unsigned long long)info);
    return ok;
}
static void log_sme_vif_map_on_csr(uint16_t tag)
{
    void *ctx = atomic_load(&sme_context);
    if (!ctx || !stock_get_vif_idx || !stock_get_iface_tag)
        return;
    uint16_t fwd = stock_get_vif_idx(ctx, tag);
    uint16_t inv = (fwd <= 16) ? stock_get_iface_tag(ctx, fwd) : 0xffffu;
    uint16_t tag0_vif = stock_get_vif_idx(ctx, 0);
    bridge_log("vif-map tag=%u fwd_vif=%u inv_tag=0x%x tag0_vif=%u", (unsigned)tag, (unsigned)fwd,
               (unsigned)inv, (unsigned)tag0_vif);
}

/* Return offsets in the pinned libwcm. Both BSS paths prepare a legacy START
 * (HIP 0x0334); HTOP_*_RET prepare IE 61 (HT Operation) for Beacon, ProbeRsp,
 * AssocRsp and ReassocRsp; SCAN_LIST_RET prepares the pre-START channel-6
 * MLME_SCAN_REQ (HIP 0x02a8). Autonomous and station paths stay outside scope. */
enum {
    START_DIRECT_RET = 0x1b2eac,
    START_SCAN_CFM_RET = 0x1adf3c,
    HTOP_DIRECT_RET = 0x1b3041,
    HTOP_SCAN_CFM_RET = 0x1ae06c,
    SCAN_LIST_RET = 0x218d59,
    BSS_LOOKUP_RET = 0x1e1093,
    SCAN_LOOKUP_RET_A = 0x220d60,
    SCAN_LOOKUP_RET_B = 0x220e1b
};
CHANNEL_EXPORT void csr_wifi_sme_prepare_htOperationField(void *ctx, const void *ap_cfg,
                                                          unsigned ch, uint8_t *ht_op,
                                                          uint8_t *iface)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!stock_ht_op)
        _exit(126);
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    uint16_t owned_tag = UINT16_MAX;
    if (channel_abi &&
        (caller == vendor_base + HTOP_SCAN_CFM_RET || caller == vendor_base + HTOP_DIRECT_RET) &&
        ctx && ctx == atomic_load(&sme_context) && ch == AP_CH && ht_op && iface && ap_cfg &&
        ((const uint8_t *)ap_cfg)[0] == AP_TYPE_LEGACY) {
        pthread_mutex_lock(&g_lock);
        if ((g_phase == BRIDGE_PHASE_AP_STARTING || g_phase == BRIDGE_PHASE_AP_READY) &&
            g_vif_added && g_nme_vif_ready && g_generation && g_eff_channel == AP_CH &&
            is_secondary(iface, g_ap_tag, g_ap_mac) && field16(iface + 0x34) == AP_CH) {
            owned_tag = g_ap_tag;
        }
        pthread_mutex_unlock(&g_lock);
        if (owned_tag != UINT16_MAX && stock_iface) {
            uint8_t *mut_iface = stock_iface(ctx, owned_tag);
            if (mut_iface == iface && mut_iface != stock_iface(ctx, 0) &&
                mut_iface != stock_iface(ctx, 0xffff)) {
                mut_iface[0x1a4] = (uint8_t)(mut_iface[0x1a4] & ~AP_HT_20MHZ_CLEAR);
            } else {
                owned_tag = UINT16_MAX;
            }
        } else {
            owned_tag = UINT16_MAX;
        }
    }
    errno = saved;
    stock_ht_op(ctx, ap_cfg, ch, ht_op, iface);
    if (owned_tag != UINT16_MAX) {
        saved = errno;
        uint8_t prior_mcs0 = ht_op[7];
        if (owned_tag == 2)
            ht_op[5] &= (uint8_t)~0x80u;
        memset(ht_op + 7, 0, 16);
        bridge_log("htop tag=%u ch=%u info0=%02x basic_mcs0=%02x->00", (unsigned)owned_tag, ch,
                   ht_op[2], prior_mcs0);
        errno = saved;
    }
}
CHANNEL_EXPORT uint32_t CsrWifiSmeScanUtilsChannelListDataRefCreate(void *ctx, uint16_t count,
                                                                    const uint16_t *channels,
                                                                    const void *times,
                                                                    uint8_t bss_type)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!stock_scan_list)
        _exit(126);
    struct bss_scope prior = local.bss;
    local.bss = (struct bss_scope){0};
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    if (channel_abi && caller == vendor_base + SCAN_LIST_RET && ctx &&
        ctx == atomic_load(&sme_context) && count == 1 && channels && channels[0] == AP_CH &&
        bss_type == 0) {
        uint64_t gen = 0;
        uint16_t tag = UINT16_MAX;
        uint8_t mac[6] = {0};
        bool active = false;
        pthread_mutex_lock(&g_lock);
        if (g_phase == BRIDGE_PHASE_AP_STARTING && g_csr_inflight == CSR_INFLIGHT_AP_START &&
            g_vif_added && g_nme_vif_ready && g_generation && g_eff_channel == AP_CH) {
            gen = g_generation;
            tag = g_ap_tag;
            memcpy(mac, g_ap_mac, sizeof mac);
            active = true;
        }
        pthread_mutex_unlock(&g_lock);
        if (active && stock_iface) {
            const uint8_t *iface = stock_iface(ctx, tag);
            if (is_secondary(iface, tag, mac) && field16(iface + 0x34) == AP_CH)
                local.bss = (struct bss_scope){ctx, gen, tag, false, true};
        }
    }
    errno = saved;
    uint32_t result = stock_scan_list(ctx, count, channels, times, bss_type);
    local.bss = prior;
    return result;
}
CHANNEL_EXPORT uintptr_t csr_wifi_peer_msg_prepare_bssParams_dataRef(void *ctx, const uint8_t *ap,
                                                                     void *a3, void *a4, void *a5,
                                                                     void *a6, const uint8_t *iface,
                                                                     unsigned mode)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!stock_bss)
        _exit(126);
    struct bss_scope prior = local.bss;
    local.bss = (struct bss_scope){0};
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    bool after_scan = caller == vendor_base + START_SCAN_CFM_RET;
    if (channel_abi && (caller == vendor_base + START_DIRECT_RET || after_scan) && ctx &&
        ctx == atomic_load(&sme_context) && mode == 1 && ap && ap[0] == AP_TYPE_LEGACY) {
        uint16_t owned_tag = UINT16_MAX;
        pthread_mutex_lock(&g_lock);
        if (g_phase == BRIDGE_PHASE_AP_STARTING && g_csr_inflight == CSR_INFLIGHT_AP_START &&
            g_vif_added && g_nme_vif_ready && g_generation && g_eff_channel == AP_CH &&
            is_secondary(iface, g_ap_tag, g_ap_mac) && field16(iface + 0x34) == AP_CH) {
            local.bss = (struct bss_scope){ctx, g_generation, g_ap_tag, after_scan, false};
            owned_tag = g_ap_tag;
        }
        pthread_mutex_unlock(&g_lock);
        if (owned_tag != UINT16_MAX && stock_iface) {
            uint8_t *mut_iface = stock_iface(ctx, owned_tag);
            if (mut_iface == iface && mut_iface != stock_iface(ctx, 0) &&
                mut_iface != stock_iface(ctx, 0xffff))
                mut_iface[0x1a4] = (uint8_t)(mut_iface[0x1a4] & ~AP_HT_20MHZ_CLEAR);
        }
    }
    errno = saved;
    uintptr_t result = stock_bss(ctx, ap, a3, a4, a5, a6, iface, mode);
    local.bss = prior;
    return result;
}
CHANNEL_EXPORT uint64_t CsrWifiSmeRegDomGetConnectionChannelInfo(void *ctx, unsigned ch,
                                                                 unsigned width, unsigned freq)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!stock_lookup)
        _exit(126);
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    bool in_scan = local.bss.scan_list && (caller == vendor_base + SCAN_LOOKUP_RET_A ||
                                           caller == vendor_base + SCAN_LOOKUP_RET_B);
    bool in_bss = !local.bss.scan_list && caller == vendor_base + BSS_LOOKUP_RET;
    bool owned = local.bss.generation && local.bss.context == ctx &&
                 ctx == atomic_load(&sme_context) && (in_scan || in_bss) && ch == AP_CH && !width &&
                 !freq;
    errno = saved;
    if (!owned)
        return stock_lookup(ctx, ch, width, freq);
    uint64_t result = stock_lookup(ctx, ch, AP_WIDTH, AP_HALF_MHZ);
    saved = errno;
    if (in_scan) {
        bridge_log("SCAN tag=%u 803a=0006 width=20 freq2=4874 lookup=%012llx", local.bss.tag,
                   (unsigned long long)result);
    } else {
        pthread_mutex_lock(&g_lock);
        if (g_generation == local.bss.generation && g_ap_tag == local.bss.tag)
            channel_proof = valid_channel_info(result) ? local.bss.generation : 0;
        pthread_mutex_unlock(&g_lock);
        bridge_log("BSS tag=%u 803a=0006 width=20 freq2=4874 lookup=%012llx path=%s", local.bss.tag,
                   (unsigned long long)result, local.bss.after_scan ? "post-scan" : "direct");
    }
    errno = saved;
    return result;
}
#undef CHANNEL_EXPORT
