/* A14 AP template builders compute size, allocate that payload, then pack.
 * Bind the three calls to the same owner, thread, object and generation.
 * Bind only the four owned AP encoder sites. No client-side changes. */
typedef uint16_t (*frame_size_fn)(const void *);
typedef uint8_t (*frame_pack_fn)(uint8_t *, const void *, uint16_t);
static frame_size_fn orig_bcn_size, orig_prb_size;
static frame_pack_fn orig_bcn_pack, orig_prb_pack;

static frame_size_fn orig_assoc_size, orig_reassoc_size;
static frame_pack_fn orig_assoc_pack, orig_reassoc_pack;

static bool insert_advert(uint8_t *f, unsigned n, const struct template_binding *b)
{
    bool discovery = b->kind <= 2;
    unsigned offset = discovery ? 36 : 30;
    const uint8_t subtype[] = {0, 0x80, 0x50, 0x10, 0x30};
    if (!f || !b->kind || b->kind > 4 || n < offset || n > 2304 - EXTRA_BYTES ||
        f[0] != subtype[b->kind] || memcmp(f + 10, b->mac, 6) || memcmp(f + 16, b->mac, 6) ||
        !valid_radio_ids(&b->ids))
        return false;
    struct device_ie apple;
    make_device_ie(&apple, &b->ids);
    unsigned vendor = n;
    bool channel = false, tim = false;
    for (unsigned pos = offset; pos < n;) {
        if (pos + 2 > n)
            return false;
        unsigned id = f[pos], len = f[pos + 1];
        if (len > n - pos - 2 || id == 107)
            return false;
        if (id == 3) {
            if (channel || len != 1 || f[pos + 2] != AP_CH)
                return false;
            channel = true;
        }
        if (id == 5 && b->kind == 1) {
            /* Refuse a mismatch rather than advertising a false power-save period. */
            if (tim || len < 4 || f[pos + 2] != 0 || f[pos + 3] != 1)
                return false;
            tim = true;
        }
        if (id == 221) {
            if (len >= 4 && !memcmp(f + pos + 2, apple.header + 2, 4))
                return false;
            if (vendor == n)
                vendor = pos;
        }
        pos += 2 + len;
    }
    if ((discovery && !channel) || (b->kind == 1 && !tim))
        return false;
    for (unsigned i = n; i > vendor; i--)
        f[i + sizeof interworking - 1] = f[i - 1];
    memcpy(f + vendor, interworking, sizeof interworking);
    memcpy(f + n + sizeof interworking, &apple, sizeof apple);
    return true;
}
static uint16_t advert_size(const void *obj, unsigned kind, frame_size_fn fn, bool here)
{
    if (!fn)
        _exit(126);
    uint16_t n = fn(obj);
    if (!here || local.ad.kind != kind || !local.ad.generation)
        return n;
    if (!obj || n < (kind <= 2 ? 36 : 30) || n > 2304 - EXTRA_BYTES) {
        local.ad = (struct template_binding){0};
        return n;
    }
    local.ad.object = obj;
    local.ad.length = n;
    return (uint16_t)(n + EXTRA_BYTES);
}

static uint8_t advert_pack(uint8_t *dst, const void *obj, uint16_t capacity, unsigned kind,
                           frame_pack_fn fn, bool here)
{
    if (!fn)
        _exit(126);
    if (!here || !local.ad.object)
        return fn(dst, obj, capacity);
    struct template_binding match = local.ad;
    local.ad = (struct template_binding){0};
    if (!dst || match.object != obj || match.kind != kind || capacity != match.length + EXTRA_BYTES)
        return 0;
    pthread_mutex_lock(&g_lock);
    bool owned = match.generation == g_generation && g_vif_added && g_nme_vif_ready &&
                 g_ap_tag == 2 && g_eff_channel == AP_CH && !memcmp(g_ap_mac, match.mac, 6) &&
                 (g_phase == BRIDGE_PHASE_AP_STARTING || g_phase == BRIDGE_PHASE_AP_READY);
    pthread_mutex_unlock(&g_lock);
    if (!owned || !fn(dst, obj, match.length) || !insert_advert(dst, match.length, &match))
        return 0;
    bridge_log("CarPlay IE kind=%u size=%u apple=1 interworking=1", kind, capacity);
    return 1;
}

#define IN_SITE(off) ((uintptr_t)__builtin_return_address(0) == vendor_base + (off))
#define ADV_READY() pthread_once(&g_resolve_once, resolve_symbols)
CHANNEL_EXPORT uint16_t CsrWifiPeerMsg80211BeaconSizeof(const void *obj)
{
    ADV_READY();
    return advert_size(obj, 1, orig_bcn_size, IN_SITE(0x1e0195));
}
CHANNEL_EXPORT uint16_t CsrWifiPeerMsg80211ProbeResSizeof(const void *obj)
{
    ADV_READY();
    return advert_size(obj, 2, orig_prb_size, IN_SITE(0x1df5de));
}
CHANNEL_EXPORT uint8_t CsrWifiPeerMsg80211BeaconPack(uint8_t *dst, const void *obj, uint16_t cap)
{
    ADV_READY();
    return advert_pack(dst, obj, cap, 1, orig_bcn_pack, IN_SITE(0x1e01cc));
}
CHANNEL_EXPORT uint8_t CsrWifiPeerMsg80211ProbeResPack(uint8_t *dst, const void *obj, uint16_t cap)
{
    ADV_READY();
    return advert_pack(dst, obj, cap, 2, orig_prb_pack, IN_SITE(0x1df615));
}
CHANNEL_EXPORT uint16_t CsrWifiPeerMsg80211AssocResSizeof(const void *obj)
{
    ADV_READY();
    return advert_size(obj, 3, orig_assoc_size, IN_SITE(0x1ddbb5));
}
CHANNEL_EXPORT uint8_t CsrWifiPeerMsg80211AssocResPack(uint8_t *dst, const void *obj, uint16_t cap)
{
    ADV_READY();
    return advert_pack(dst, obj, cap, 3, orig_assoc_pack, IN_SITE(0x1ddbf7));
}
CHANNEL_EXPORT uint16_t CsrWifiPeerMsg80211ReassocResSizeof(const void *obj)
{
    ADV_READY();
    return advert_size(obj, 4, orig_reassoc_size, IN_SITE(0x1de414));
}
CHANNEL_EXPORT uint8_t CsrWifiPeerMsg80211ReassocResPack(uint8_t *dst, const void *obj,
                                                         uint16_t cap)
{
    ADV_READY();
    return advert_pack(dst, obj, cap, 4, orig_reassoc_pack, IN_SITE(0x1de45b));
}
#undef ADV_READY
#undef IN_SITE

static bool resolve_advert(void)
{
#define RESOLVE_FRAME(slot, name, offset)                                                          \
    slot = dlsym(RTLD_NEXT, #name);                                                                \
    ok &= (uintptr_t)slot == vendor_base + (offset) && dlsym(RTLD_DEFAULT, #name) == (void *)name
    bool ok = true;
    RESOLVE_FRAME(orig_bcn_size, CsrWifiPeerMsg80211BeaconSizeof, 0x19a970);
    RESOLVE_FRAME(orig_prb_size, CsrWifiPeerMsg80211ProbeResSizeof, 0x19b3a0);
    RESOLVE_FRAME(orig_bcn_pack, CsrWifiPeerMsg80211BeaconPack, 0x19abb0);
    RESOLVE_FRAME(orig_prb_pack, CsrWifiPeerMsg80211ProbeResPack, 0x19b5c0);
    RESOLVE_FRAME(orig_assoc_size, CsrWifiPeerMsg80211AssocResSizeof, 0x19a330);
    RESOLVE_FRAME(orig_assoc_pack, CsrWifiPeerMsg80211AssocResPack, 0x19a450);
    RESOLVE_FRAME(orig_reassoc_size, CsrWifiPeerMsg80211ReassocResSizeof, 0x19c6b0);
    RESOLVE_FRAME(orig_reassoc_pack, CsrWifiPeerMsg80211ReassocResPack, 0x19c7b0);
#undef RESOLVE_FRAME
    return ok;
}
