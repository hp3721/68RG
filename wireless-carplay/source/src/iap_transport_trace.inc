/* A14 libwcm 66a79069db, TEL bridge only. Narrow to the two iAP transmit
 * sites and the accepted iAP indication site. No buffers or peer IDs in the trace.
 * Keep pending host jobs in RAM. The local identifier is compared in RAM only. No disk I/O on the Bluetooth thread. */
static void (*spp_send)(uint16_t, void *);
static void (*iap_indicate)(void *, uint64_t, uint32_t);
static uintptr_t iap_direct_pc, iap_drain_pc, iap_receive_pc;

static void resolve_iap_trace(void)
{
    spp_send = dlsym(RTLD_NEXT, "CsrBtSppMsgTransport");
    iap_indicate = dlsym(RTLD_NEXT, "wcm_iap_SendNotRecvData");
    uintptr_t direct = (uintptr_t)dlsym(RTLD_NEXT, "wcm_iap_Req_Iap_Send_Data");
    uintptr_t drain = (uintptr_t)dlsym(RTLD_NEXT, "wcm_iap_Spp_Data_Cfm");
    uintptr_t rx = (uintptr_t)dlsym(RTLD_NEXT, "wcm_iap_Spp_Data_Ind");
    if (direct && drain == direct + 0x2b00 && rx == direct + 0x2ca0 &&
        (uintptr_t)spp_send == direct + 0x135c50 && (uintptr_t)iap_indicate == direct - 0x14a0) {
        iap_direct_pc = direct + 0x477;
        iap_drain_pc = drain + 0x102;
        iap_receive_pc = rx + 0x208;
    }
}

struct bt_note {
    uint64_t ms;
    unsigned code, detail;
};
enum { BT_SLOTS = 64, BT_TX = 0x10000, BT_ACK_MATCH = 0x20000, BT_SPLIT = 0x20001 };
static struct bt_note bt_notes[BT_SLOTS];
static atomic_uint bt_write, bt_read, bt_lost;
static atomic_flag bt_busy = ATOMIC_FLAG_INIT;
static uint64_t bt_ack_end;
static uint8_t bt_channel, bt_seq;
static unsigned bt_split_seen, bt_aligned;

static void bt_record(unsigned, unsigned);
static void bt_split(bool tx)
{
    if (!(bt_split_seen & (1u << tx)))
        bt_record(BT_SPLIT, tx);
    bt_split_seen |= 1u << tx;
}

static unsigned bt_word(const uint8_t *p)
{
    return (p[0] << 8) | p[1];
}
static void bt_record(unsigned code, unsigned detail)
{
    unsigned w = atomic_load(&bt_write);
    if (w - atomic_load(&bt_read) >= BT_SLOTS) {
        atomic_fetch_add(&bt_lost, 1);
        return;
    }
    bt_notes[w % BT_SLOTS] = (struct bt_note){mono_ms(), code, detail};
    atomic_store(&bt_write, w + 1);
}

/* ID information only. Inspect the declared message lists and wireless
 * component tags. Never interpret a partial identification as missing fields. */
static atomic_uint_fast64_t local_advertised;
static uint64_t compact_local(const uint8_t *p)
{
    uint64_t mac = 0;
    memcpy(&mac, p, 6);
    return mac;
}
#include "iap_id_stream.inc"
static void bt_progress(uint64_t, unsigned);

static void bt_flush(void)
{
    unsigned lost = atomic_exchange(&bt_lost, 0);
    if (lost)
        bridge_log("BT dropped=%u", lost);
    for (unsigned i = 0; i < 8; i++) {
        unsigned r = atomic_load(&bt_read);
        if (r == atomic_load(&bt_write))
            break;
        struct bt_note e = bt_notes[r % BT_SLOTS];
        atomic_store(&bt_read, r + 1);
        if ((e.code & 0xfff00) == 0x26500)
            bridge_log("retry ms=%llu event=%u", (unsigned long long)e.ms, e.code & 255);
        else if ((e.code & 0xfff00) == 0x26400)
            bridge_log("decision ms=%llu event=%u", (unsigned long long)e.ms, e.code & 255);
        else if ((e.code & 0xfff00) == 0x26300)
            bridge_log("intent ms=%llu event=%u psm=%u", (unsigned long long)e.ms, e.code & 255,
                       e.detail);
        else if ((e.code & 0xfff00) == 0x26200)
            bridge_log("queue ms=%llu event=%u profile=%u", (unsigned long long)e.ms, e.code & 255,
                       e.detail);
        else if ((e.code & 0xfff00) == 0x26000)
            bridge_log("plan ms=%llu path=%u mask=%x first=%x count=%u moved=%u",
                       (unsigned long long)e.ms, e.code & 255, e.detail & 511,
                       (e.detail >> 9) & 511, (e.detail >> 18) & 15, e.detail >> 22);
        else if ((e.code & 0xfff00) == 0x26100)
            bridge_log("request ms=%llu profile=%x accepted=%u", (unsigned long long)e.ms,
                       e.code & 255, e.detail);
        else
            bridge_log("BT ms=%llu code=%x flags=%u", (unsigned long long)e.ms, e.code, e.detail);
    }
}

static unsigned bt_observe(uintptr_t pc, const uint8_t *m, uint64_t remote)
{
    if (!pc || !m)
        return 0;
    bool tx = pc == iap_direct_pc || pc == iap_drain_pc;
    if (!tx && pc != iap_receive_pc)
        return 0;
    uint16_t type, n;
    const uint8_t *data;
    memcpy(&type, m, 2);
    if (tx && type != 4)
        return 0;
    memcpy(&n, m + (tx ? 4 : 6), 2);
    if (!n)
        return 0;
    memcpy(&data, m + 8, sizeof data);
    return bt_stream_feed(tx, m[tx ? 2 : 4], data, n, remote);
}

static unsigned bt_inspect(uintptr_t pc, const uint8_t *m)
{
    return bt_observe(pc, m, 0);
}

__attribute__((visibility("default"), noinline)) void CsrBtSppMsgTransport(uint16_t q, void *msg)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!spp_send)
        _exit(126);
    bt_inspect((uintptr_t)__builtin_return_address(0), msg);
    errno = saved;
    spp_send(q, msg);
}

__attribute__((visibility("default"), noinline)) void
wcm_iap_SendNotRecvData(void *msg, uint64_t addr, uint32_t connection)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!iap_indicate)
        _exit(126);
    uint8_t mac[] = {addr >> 56, addr >> 48, addr >> 32, addr >> 16, addr >> 8, addr};
    unsigned events = bt_observe((uintptr_t)__builtin_return_address(0), msg, compact_local(mac));
    errno = saved;
    iap_indicate(msg, addr, connection);
    int after = errno;
    bt_progress(addr, events);
    errno = after;
}
