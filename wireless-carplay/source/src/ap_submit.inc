#include "ap_elements.h"
/* Filled by the bridge before start, stable until scheduler retirement. */
struct ap_radio_ids g_radio_ids;
/* Only on the pinned SME scheduler thread during the bound AP start.
 * 9ac002..53 copies the first three local AC entries into a four-entry
 * RouterCtrl message. Match the entire bad input, then use the full MIB
 * source including VO. Never infer the missing category from adjacent RAM. */
static void repair_qos(uint8_t *p)
{
    if (s.stopping || s.qos_seen || !s.ap_mode || s.tag != 2 || s.iface != s.tag || !s.vif_index ||
        s.vif_index == 0xffff || !s.have_mac || atomic_load(&fault) ||
        word(p, 2) != CSR_WIFI_ROUTER_IFACEQUEUE || word(p, 3) != CSR_WIFI_SME_IFACEQUEUE ||
        word(p, 8) != s.tag || word(p, 10) != 1)
        return;
    s.qos_seen = true;
    uint8_t expected[24] = {0}, packed[24] = {0};
    for (unsigned i = 0; i < 4; ++i) {
        const struct ap_ac_params *a = &ap_ac[i];
        if (i < 3) {
            uint8_t *m = expected + 8 * i;
            m[0] = a->cwmin;
            m[1] = a->cwmax;
            m[2] = a->aifs;
            memcpy(m + 4, &a->txop, 2);
            m[6] = a->acm;
        }
        uint8_t *q = packed + 6 * i;
        q[0] = a->aifs;
        q[1] = a->cwmin;
        q[2] = a->cwmax;
        memcpy(q + 4, &a->txop, 2);
    }
    if (!memcmp(p + 24, expected, 24)) {
        memcpy(p + 24, packed, 24);
        trace_event2("qos_repacked", 4, s.vif_index);
    } else
        trace_event2(!memcmp(p + 24, packed, 24) ? "qos_already_valid" : "qos_unknown_layout", 0,
                     s.vif_index);
}

/* Mismatch bits are scalar diagnostics. Never log the bytes or change the
 * templates. Dynamic updates and probe offload can have other lengths. */
enum {
    BAD_HEADER = 1,
    BAD_TA = 2,
    BAD_BSSID = 4,
    BAD_TLV = 8,
    BAD_DS = 16,
    BAD_HT = 32,
    BAD_RSN = 64,
    BAD_WMM = 128,
    BAD_SSID = 256,
    BAD_VIF = 512,
    BAD_COMMAND = 1024,
    BAD_COUNTRY = 2048,
    BAD_APPLE = 4096,
    BAD_INTERWORK = 8192,
    BAD_DTIM = 16384
};
static unsigned inspect_template(const uint8_t *f, unsigned n, bool beacon)
{
    static const uint8_t rsn[] = {1,   0, 0, 15, 172, 4,  1,   0, 0,  15,
                                  172, 4, 1, 0,  0,   15, 172, 2, 12, 0};
    static const uint8_t wmm[] = {0,  80,  242, 2, 1,  1,  128, 0, 3,  164, 0,  0,
                                  39, 164, 0,   0, 66, 67, 94,  0, 98, 50,  47, 0};
    if (!f || n < 36 || n > 2304)
        return BAD_HEADER;
    unsigned bad =
        (f[0] != (beacon ? 0x80 : 0x50) || !(f[34] & 0x10) || !(f[34] & 1)) ? BAD_HEADER : 0;
    if (!s.have_mac || memcmp(f + 10, s.ap_mac, 6))
        bad |= BAD_TA;
    if (!s.have_mac || memcmp(f + 16, s.ap_mac, 6))
        bad |= BAD_BSSID;
    unsigned seen = 0;
    for (unsigned i = 36; i < n;) {
        if (n - i < 2)
            return bad | BAD_TLV;
        unsigned id = f[i], len = f[i + 1], bit = 0;
        i += 2;
        if (len > n - i)
            return bad | BAD_TLV;
        const uint8_t *v = f + i;
        bool ok = true;
        if (id == 3) {
            bit = BAD_DS;
            ok = len == 1 && v[0] == 6;
        } else if (id == 7) {
            bit = BAD_COUNTRY;
            ok = len == 6 && !memcmp(v, "US ", 3) && v[3] == 1 && v[4] == 11 && v[5] <= 20;
        } else if (id == 61) {
            bit = BAD_HT;
            ok = len == 22 && v[0] == 6 && !(v[1] & 7) && !v[2] && !v[3] && !(v[4] & 0xc0) &&
                 !v[5] && !memcmp(v + 6, (uint8_t[16]){0}, 16);
        } else if (id == 48) {
            bit = BAD_RSN;
            ok = len == sizeof rsn && !memcmp(v, rsn, len);
        } else if (id == 5 && beacon) {
            bit = BAD_DTIM;
            ok = len >= 4 && v[0] == 0 && v[1] == 1;
        } else if (id == 107) {
            bit = BAD_INTERWORK;
            ok = len == 3 && !memcmp(v, interworking + 2, 3);
        } else if (id == 221 && len >= 4 && !memcmp(v, (uint8_t[4]){0, 0xa0, 0x40, 0}, 4)) {
            bit = BAD_APPLE;
            ok = false;
            if (len == sizeof(struct device_ie) - 2) {
                struct device_ie actual, expected;
                memcpy(&actual, v - 2, sizeof actual);
                make_device_ie(&expected, &g_radio_ids);
                ok = valid_radio_ids(&g_radio_ids) && !memcmp(&actual, &expected, sizeof actual);
            }
        } else if (id == 221 && len >= 4 && !memcmp(v, wmm, 4)) {
            bit = BAD_WMM;
            ok = len == sizeof wmm && !memcmp(v, wmm, len);
        } else if (id == 0) {
            bit = BAD_SSID;
            ok = len > 0 && len <= 32;
            if (ok && beacon && !s.bcn_len) {
                s.bcn_len = len;
                memcpy(s.bcn_name, v, len);
            } else
                ok = ok && len == s.bcn_len && !memcmp(v, s.bcn_name, len);
        }
        if (!ok || (seen & bit))
            bad |= bit;
        seen |= bit;
        i += len;
    }
    return bad | (((beacon ? BAD_DTIM : 0) | BAD_APPLE | BAD_INTERWORK | BAD_COUNTRY | BAD_DS |
                   BAD_HT | BAD_RSN | BAD_WMM | BAD_SSID) &
                  ~seen);
}

static void submit_audit(uint16_t sig, const uint8_t *cmd, unsigned n, uint16_t vif,
                         const uint8_t *frame, unsigned size)
{
    if (s.stopping || !s.have_mac || s.tag != 2 || s.iface != s.tag)
        return;
    if (sig == 0x0414) {
        unsigned bad = n < 28 ? BAD_COMMAND
                              : ((memcmp(cmd + 16, s.ap_mac, 6) ? BAD_TA : 0) |
                                 (memcmp(cmd + 22, s.ap_mac, 6) ? BAD_BSSID : 0));
        trace_event2("vif_identity", bad, n);
    } else if ((sig == 0x334 || sig == 0x318) && s.audits < 8) {
        ++s.audits;
        bool beacon = sig == 0x334;
        unsigned bad = inspect_template(frame, size, beacon);
        if (!s.vif_index || s.vif_index != vif)
            bad |= BAD_VIF;
        if (beacon && (n < 22 || memcmp(cmd + 16, s.ap_mac, 6)))
            bad |= BAD_COMMAND;
        trace_event2(beacon ? "beacon_check" : "probe_check", bad, size);
    }
}
