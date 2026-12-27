/* CSR6030 observer and stock ApResMgr PortConfigureReq tag fix.
 * No owner actions, resets or radio sends. Scalar-only client-join diagnostics. */
#define _GNU_SOURCE
#include "nme_lower_native.h"
#include <dlfcn.h>
#include <pthread.h>
#include <string.h>
#include <errno.h>
#include <stddef.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdatomic.h>
extern uint16_t CSR_WIFI_NME_IFACEQUEUE, CSR_WIFI_ROUTER_IFACEQUEUE, CSR_WIFI_SME_IFACEQUEUE;
static struct {
    bool ap_mode, qos_seen;
    unsigned audits, bcn_len;
    uint8_t bcn_name[32];
    bool started, stopping, issued[4], done[4], passed[4], have_mac;
    uint8_t handle, ap_mac[6];
    uint16_t owner, tag, iface, vif_index;
    uint64_t life, gen;
    pthread_t thread;
    struct nme_lower_fact facts[16];
    unsigned head, count;
    struct nme_lower_ap_metadata metadata;
    bool metadata_copied, metadata_ready;
    void (*wake)(void *);
    void *context;
} s;
static atomic_bool bound, retired, reusable;
static _Atomic(const char *) fault;
static struct nme_trace traces[128];
static unsigned trace_read, trace_written, trace_dropped, trace_seq;
static bool fault_reported;
static atomic_bool prior_ap_use;
static pthread_mutex_t bind_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t loader_once = PTHREAD_ONCE_INIT;
static void *provider, *provider_base;
static void *retained[3];
static bool supported = true;
static uint8_t (*get_original)(uint16_t *, void **);
static void (*put_original)(uint16_t, uint16_t, void *);
static void (*handler_original)(void **);
#define NME_EXPORT __attribute__((visibility("default"), noinline))
NME_EXPORT uint8_t CsrSchedMessageGet(uint16_t *family, void **message);
NME_EXPORT void CsrSchedMessagePut(uint16_t queue, uint16_t family, void *message);
NME_EXPORT void CsrWifiNmeHandler(void **state);
/* Launcher pins SHA256 66a79069db2eadada3e5646a5fba23eff1d34a8472cad85bbaa02968f6822b9c.
 * Runtime checks retain that loaded provider and verify its exact entry offsets.
 * These offset checks do not replace the launcher's full-file hash check. */
/* Diagnostic only: fixed symbol/reason strings, no request or profile data. */
static void incompatible(const char *name, const char *reason)
{
    const char *parts[] = {"NME_LOWER incompatible_original symbol=", name, " reason=", reason,
                           " exit=126 fallback=0\n"};
    for (unsigned n = 0; n < sizeof parts / sizeof parts[0]; ++n) {
        ssize_t ignored = write(2, parts[n], strlen(parts[n]));
        (void)ignored;
    }
    _exit(126);
}
static void *checked(const char *name, uintptr_t offset)
{
    if (!provider) {
        supported = false;
        return NULL;
    }
    void *p = dlsym(provider, name);
    Dl_info i;
    if (!p || !dladdr(p, &i) || !i.dli_fname || !i.dli_fbase || i.dli_saddr != p) {
        supported = false;
        return NULL;
    }
    const char *leaf = strrchr(i.dli_fname, '/');
    leaf = leaf ? leaf + 1 : i.dli_fname;
    if (strcmp(leaf, "libwcm.so") || (uintptr_t)p - (uintptr_t)i.dli_fbase != offset ||
        (provider_base && provider_base != i.dli_fbase)) {
        supported = false;
        return NULL;
    }
    provider_base = i.dli_fbase;
    return p;
}
static void *original(const char *name, unsigned index)
{
    void *p = dlsym(RTLD_NEXT, name);
    Dl_info i, self;
    /* A callable retained next definition is the forwarding contract. Layout
  * checks qualify only optional observation. Missing originals remain an
  * unsupported preload which deployment preflight must exclude. */
    if (!p || !dladdr(p, &i) || !i.dli_fname || !i.dli_fbase || i.dli_saddr != p ||
        !dladdr((void *)original, &self) || i.dli_fbase == self.dli_fbase)
        incompatible(name, "missing_original");
    retained[index] = dlopen(i.dli_fname, RTLD_NOW | RTLD_NOLOAD);
    if (!retained[index] || dlsym(retained[index], name) != p)
        incompatible(name, "unretained_original");
    return p;
}
static void prepare(void)
{
    provider = dlopen("libwcm.so", RTLD_NOW | RTLD_NOLOAD);
    get_original = original("CsrSchedMessageGet", 0);
    if (checked("CsrSchedMessageGet", 0x3f98b0) != (void *)get_original ||
        dlsym(RTLD_DEFAULT, "CsrSchedMessageGet") != (void *)CsrSchedMessageGet)
        supported = false;
    put_original = original("CsrSchedMessagePut", 1);
    if (checked("CsrSchedMessagePut", 0x3f9640) != (void *)put_original ||
        dlsym(RTLD_DEFAULT, "CsrSchedMessagePut") != (void *)CsrSchedMessagePut)
        supported = false;
    handler_original = original("CsrWifiNmeHandler", 2);
    if (checked("CsrWifiNmeHandler", 0x14a210) != (void *)handler_original ||
        dlsym(RTLD_DEFAULT, "CsrWifiNmeHandler") != (void *)CsrWifiNmeHandler)
        supported = false;
    if (checked("CSR_WIFI_ROUTER_IFACEQUEUE", 0x85a428) != &CSR_WIFI_ROUTER_IFACEQUEUE ||
        checked("CSR_WIFI_SME_IFACEQUEUE", 0x85a42a) != &CSR_WIFI_SME_IFACEQUEUE ||
        checked("CSR_WIFI_NME_IFACEQUEUE", 0x85a43e) != &CSR_WIFI_NME_IFACEQUEUE)
        supported = false;
}
static void ensure(void)
{
    if (pthread_once(&loader_once, prepare))
        incompatible("loader_once", "initialization");
}
bool nme_lower_available(void)
{
    int saved = errno;
    ensure();
    bool ok = supported;
    errno = saved;
    return ok;
}
static _Thread_local bool inside;
static _Thread_local bool waking;
static _Thread_local unsigned gets;
static void fail(const char *why)
{
    const char *empty = NULL;
    atomic_compare_exchange_strong(&fault, &empty, why);
}
const char *nme_lower_fault_reason(void)
{
    return atomic_load(&fault);
}
static uint64_t obs_mono_us(void)
{
    struct timespec ts = {0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        return 0;
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000ULL);
}
static struct nme_trace *trace_event2(const char *name, unsigned value, unsigned aux)
{
    /* One binding per process. Saturation never changes lifecycle evidence. */
    unsigned cap = sizeof traces / sizeof traces[0];
    unsigned seq = ++trace_seq;
    uint64_t us = obs_mono_us();
    if (trace_written + 1 < cap) {
        struct nme_trace *t = &traces[trace_written++];
        *t =
            (struct nme_trace){.event = name, .obs_us = us, .seq = seq, .value = value, .aux = aux};
        return t;
    }
    if (trace_written + 1 == cap)
        traces[trace_written++] =
            (struct nme_trace){.event = "trace_ring_full", .obs_us = us, .seq = seq, .value = cap};
    else
        ++trace_dropped;
    return NULL;
}
static void trace_event(const char *name, unsigned value)
{
    trace_event2(name, value, 0);
}
bool nme_lower_trace_take(struct nme_trace *out)
{
    if (!out || !atomic_load(&bound) || inside || !pthread_equal(s.thread, pthread_self()) ||
        trace_read == trace_written)
        return false;
    *out = traces[trace_read++];
    return true;
}
void nme_lower_trace_stats(unsigned *total, unsigned *dropped)
{
    if (total)
        *total = trace_seq;
    if (dropped)
        *dropped = trace_dropped;
}
bool nme_lower_first_ap_unused(void)
{
    int saved = errno;
    ensure();
    bool ok =
        supported && !atomic_load(&prior_ap_use) && !atomic_load(&bound) && !atomic_load(&fault);
    errno = saved;
    return ok;
}
bool nme_lower_can_reuse(void)
{
    return atomic_load(&reusable) && atomic_load(&retired) && !atomic_load(&prior_ap_use) &&
           !atomic_load(&fault);
}
static void prior_use(uint16_t family, const void *message)
{
    if (!message)
        return;
    uint16_t type;
    memcpy(&type, message, sizeof type);
    if (type >= 0x8000 || !(family == 0x426 || family == 0x427 || (family == 0x407 && type <= 1)))
        return;
    pthread_mutex_lock(&bind_lock);
    if (!atomic_load(&bound) || atomic_load(&retired))
        atomic_store(&prior_ap_use, true);
    else if (family == 0x427)
        fail("competing_p2p");
    pthread_mutex_unlock(&bind_lock);
}
/* One binding per process. Only scheduler-thread code touches this table.
 * The optional root-owned TEL group reference never selects a peer or changes traffic. */
static struct {
    uint8_t addr[32][6], phone[6];
    unsigned used, phone_probe_rx, phone_probe_tx;
    bool configured;
    const char *reference_error;
} peers;

static bool unicast(const uint8_t *a)
{
    static const uint8_t zero[6] = {0};
    return !(a[0] & 1) && memcmp(a, zero, 6) != 0;
}
static int hex_digit(unsigned c)
{
    if (c >= '0' && c <= '9')
        return (int)c - '0';
    c |= 32;
    return c >= 'a' && c <= 'f' ? (int)c - 'a' + 10 : -1;
}
/* Pinned x86-64 glibc 2.24 stat ABI. No dependency on GLIBC_2.33 fstat. */
extern int __fxstat(int, int, struct stat *);
/* Return a bounded diagnostic label, or NULL on success. A status probe
 * uses a stack buffer only. Never expose the address in diagnostics. */
#define REFERENCE_PATH "/run/gr86-carplay-peer"
static const char *read_reference(const char *path, uid_t owner, uint8_t out[6])
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) {
        if (errno == ENOENT)
            return "missing";
        if (errno == EACCES || errno == EPERM)
            return "permission_denied";
        if (errno == ELOOP)
            return "symlink";
        return "open_error";
    }
    struct stat st;
    uint8_t text[19], mac[6];
    const char *error = NULL;
    if (__fxstat(1, fd, &st))
        error = "stat_error";
    else if (!S_ISREG(st.st_mode))
        error = "file_type";
    else if (st.st_uid != owner)
        error = "owner";
    else if (st.st_gid != getegid())
        error = "group";
    else if ((st.st_mode & 07777) != 0640)
        error = "mode";
    else if (st.st_nlink != 1)
        error = "link_count";
    else if (st.st_size != 18)
        error = "length";
    else if (read(fd, text, sizeof text) != 18)
        error = "read_error";
    close(fd);
    if (error)
        return error;
    if (text[17] != '\n')
        return "format";
    for (unsigned i = 0; i < 6; i++) {
        int a = hex_digit(text[3 * i]), b = hex_digit(text[3 * i + 1]);
        if (a < 0 || b < 0 || (i < 5 && text[3 * i + 2] != ':'))
            return "format";
        mac[i] = (uint8_t)((a << 4) | b);
    }
    if (!unicast(mac))
        return "not_unicast";
    memcpy(out, mac, 6);
    return NULL;
}
static const char *load_reference(uint8_t out[6])
{
    int saved = errno;
    const char *err = read_reference(REFERENCE_PATH, 0, out);
    errno = saved;
    return err;
}
const char *nme_lower_reference_probe(void)
{
    uint8_t scratch[6];
    const char *err = load_reference(scratch);
    return err ? err : "ok";
}
const char *nme_lower_reference_status(void)
{
    return peers.configured ? "ok" : (peers.reference_error ? peers.reference_error : "not_bound");
}
static void label_peer(struct nme_trace *t, const uint8_t *a)
{
    if (!t || !unicast(a) || (s.have_mac && !memcmp(a, s.ap_mac, 6)))
        return;
    if (peers.configured)
        t->phone = !memcmp(peers.phone, a, 6) ? 1 : 2;
    unsigned i = 0;
    while (i < peers.used && memcmp(a, peers.addr[i], 6))
        ++i;
    if (i == peers.used) {
        if (i >= sizeof peers.addr / sizeof peers.addr[0])
            return;
        memcpy(peers.addr[peers.used++], a, 6);
    }
    t->peer = (uint8_t)(i + 1);
}
bool nme_lower_reference_ready(void)
{
    return peers.configured;
}
bool nme_lower_bind(uint16_t owner, uint64_t life, uint64_t gen, uint16_t tag, uint16_t iface,
                    const uint8_t ap_mac[6], void (*wake)(void *), void *context)
{
    ensure();
    pthread_mutex_lock(&bind_lock);
    if (!supported || atomic_load(&prior_ap_use) || atomic_load(&fault) || !life || !gen || !wake ||
        tag == UINT16_MAX || owner == CSR_WIFI_NME_IFACEQUEUE) {
        pthread_mutex_unlock(&bind_lock);
        return false;
    }
    bool again = atomic_load(&bound);
    if (again) {
        /* Only the original CSR thread may recycle a fully drained generation.
   * Keep the published thread identity immutable across the reset. */
        if (!nme_lower_can_reuse() || inside || waking ||
            !pthread_equal(s.thread, pthread_self()) || s.owner != owner || s.life != life ||
            s.gen == gen || s.count || trace_read != trace_written) {
            pthread_mutex_unlock(&bind_lock);
            return false;
        }
        atomic_store(&reusable, false);
        memset(&s, 0, offsetof(__typeof__(s), thread));
        memset((char *)&s + offsetof(__typeof__(s), facts), 0,
               sizeof s - offsetof(__typeof__(s), facts));
        memset(traces, 0, sizeof traces);
        trace_read = trace_written = trace_dropped = trace_seq = 0;
    }
    peers.reference_error = load_reference(peers.phone);
    peers.configured = peers.reference_error == NULL;
    s.owner = owner;
    s.life = life;
    s.gen = gen;
    s.tag = tag;
    s.iface = iface;
    s.vif_index = 0;
    s.have_mac = ap_mac != NULL;
    if (ap_mac)
        memcpy(s.ap_mac, ap_mac, 6);
    if (!again)
        s.thread = pthread_self();
    s.wake = wake;
    s.context = context;
    atomic_store(&retired, false);
    atomic_store(&bound, true);
    pthread_mutex_unlock(&bind_lock);
    return true;
}
bool nme_lower_retire(uint64_t life, uint64_t gen, bool never_sent)
{
    if (!atomic_load(&bound) || atomic_load(&retired) || atomic_load(&fault) || inside ||
        !pthread_equal(s.thread, pthread_self()) || s.life != life || s.gen != gen || s.count)
        return false;
    if (never_sent) {
        if (s.started || s.stopping)
            return false;
        for (unsigned i = 0; i < 4; ++i)
            if (s.issued[i] || s.done[i])
                return false;
    } else {
        if (!s.started || !s.stopping)
            return false;
        for (unsigned i = 0; i < 4; ++i)
            if (!s.issued[i] || !s.done[i] || !s.passed[i])
                return false;
    }
    memset(&peers, 0, sizeof peers);
    atomic_store(&retired, true);
    atomic_store(&reusable, !never_sent && trace_read == trace_written);
    return true;
}
static void fact(unsigned index, bool done, uint16_t status, uint8_t handle)
{
    if (s.count == 16) {
        fail("fact_overflow");
        return;
    }
    s.facts[(s.head + s.count++) % 16] = (struct nme_lower_fact){
        s.life, s.gen, (enum nme_lower_kind)(index * 2 + (done ? 1 : 0)), status, handle};
}
int nme_lower_take(struct nme_lower_fact *out)
{
    if (!atomic_load(&bound) || !pthread_equal(s.thread, pthread_self()) || inside || !out)
        return -1;
    /* Drain captured diagnostics even on a sticky fault. Always return the
  * terminal error before the caller can evaluate readiness or retirement. */
    if (!s.count)
        return atomic_load(&fault) ? -1 : 0;
    *out = s.facts[s.head];
    s.head = (s.head + 1) % 16;
    --s.count;
    return 1;
}
static uint16_t word(const void *p, unsigned n)
{
    uint16_t v;
    memcpy(&v, (const char *)p + n * 2, 2);
    return v;
}
static uint16_t u16_at(const void *p, unsigned off)
{
    uint16_t v;
    memcpy(&v, (const char *)p + off, 2);
    return v;
}
static uint32_t u32_at(const void *p, unsigned off)
{
    uint32_t v;
    memcpy(&v, (const char *)p + off, 4);
    return v;
}
bool nme_lower_ap_metadata(uint64_t life, uint64_t gen, struct nme_lower_ap_metadata *out)
{
    if (!out || !atomic_load(&bound) || atomic_load(&retired) || atomic_load(&fault) || inside ||
        !pthread_equal(s.thread, pthread_self()) || s.life != life || s.gen != gen ||
        !s.metadata_ready || s.stopping || !s.done[0] || !s.passed[0] || !s.done[2] || !s.passed[2])
        return false;
    *out = s.metadata;
    return true;
}
/* Observe SME <-> RouterCtrl (0x0401) traffic on the Synergy scheduler thread
 * outside CsrWifiNmeHandler, and fix stock ApResMgr 0x30169bc289 putting
 * vifIndex instead of interfaceTag into PortConfigureReq (+0x10). */
#include "ap_ac.h"
#include "ap_submit.inc"
static void observe_sme_router(uint16_t queue, uint16_t family, void *p, bool from_get)
{
    if (inside || !p || family != 0x401 || !atomic_load(&bound) || atomic_load(&retired) ||
        !pthread_equal(s.thread, pthread_self()) || !s.started)
        return;
    if (word(p, 1) != 0x401)
        return;
    uint16_t type = word(p, 0);
    if (!from_get) {
        if (queue != CSR_WIFI_ROUTER_IFACEQUEUE)
            return;
        if (type == 5) {
            repair_qos(p);
            return;
        }
        if (type == 0x0004) {
            uint16_t req_tag = u16_at(p, 0x10);
            if (word(p, 3) == CSR_WIFI_SME_IFACEQUEUE && req_tag != s.iface && req_tag != 0 &&
                ((s.vif_index != 0 && req_tag == s.vif_index) || req_tag > 2)) {
                uint16_t fixed = s.iface;
                memcpy((char *)p + 0x10, &fixed, sizeof fixed);
                trace_event2("port_cfg_tag_fix", req_tag, fixed);
                req_tag = fixed;
            }
            if (req_tag == s.iface)
                trace_event2("sme_port_cfg_req", u16_at(p, 0x14), u16_at(p, 0x16));
            return;
        }
        if (type == 0x0013) {
            if (u16_at(p, 0x10) == s.iface) {
                uint8_t mode = ((const uint8_t *)p)[0x14];
                uint16_t vif = u16_at(p, 0x1e);
                s.ap_mode = mode == 3 && vif != 0 && vif != 0xffff && s.vif_index == vif;
                if (mode == 3 && vif != 0 && vif != 0xffff)
                    s.vif_index = vif;
                trace_event2("mode_set_req", mode, vif);
            }
            return;
        }
        if (type == 0x0014) {
            if (u16_at(p, 0x10) == s.iface)
                label_peer(trace_event2("peer_add_req", u16_at(p, 0x1a), u16_at(p, 0x12)),
                           (const uint8_t *)p + 0x14);
            return;
        }
        if (type == 0x0015) {
            if (u16_at(p, 0x10) == s.iface)
                trace_event("peer_del_req", u32_at(p, 0x14));
            return;
        }
        if (type == 0x0001) {
            uint16_t cmd_len = u16_at(p, 0x10), d1_len = u16_at(p, 0x20);
            const uint8_t *cmd = NULL, *d1 = NULL;
            memcpy(&cmd, (const char *)p + 0x18, sizeof cmd);
            memcpy(&d1, (const char *)p + 0x28, sizeof d1);
            if (!cmd || cmd_len < 2)
                return;
            uint16_t sig = u16_at(cmd, 0);
            uint16_t svif = cmd_len >= 0x10 ? u16_at(cmd, 0x0e) : 0;
            uint16_t arg1 = cmd_len >= 0x12 ? u16_at(cmd, 0x10) : 0;
            submit_audit(sig, cmd, cmd_len, svif, d1, d1_len);
            if (sig == 0x0414)
                trace_event2("hip_add_vif_req", arg1, svif);
            else if (sig == 0x02a8)
                trace_event2("hip_scan_req", d1_len, svif);
            else if (sig == 0x0334)
                trace_event2("hip_add_bss_req", d1_len, svif);
            else if (sig == 0x0318)
                trace_event2("hip_add_tmpl_req", d1_len, svif);
            else if (sig == 0x031c)
                trace_event2("hip_cfg_queue_req", arg1, svif);
            else if (sig == 0x0268)
                trace_event2("hip_setkeys_req", arg1, svif);
            else if (sig == 0x0338)
                trace_event2("hip_del_bss_req", 0, svif);
            else if (sig == 0x0416)
                trace_event2("hip_del_vif_req", 0, svif);
            else if (sig == 0x0110 && s.vif_index && svif == s.vif_index && d1 && d1_len >= 24) {
                uint8_t fc0 = d1[0], fc1 = d1[1], sub = (uint8_t)((fc0 >> 4) & 0x0fu);
                /* Probes can be offloaded. Log only matched visible probes, capped
      * separately per direction so they cannot exhaust lifecycle traces. */
                bool phone_probe = fc0 == 0x50 && peers.configured &&
                                   !memcmp(d1 + 4, peers.phone, 6) && peers.phone_probe_tx < 8;
                if (phone_probe)
                    ++peers.phone_probe_tx;
                if (phone_probe || ((fc0 & 0x0cu) == 0 && sub != 8 && sub != 5 && sub != 4)) {
                    unsigned hlen = (fc1 & 0x80u) ? 28u : 24u, code = 0;
                    if (sub == 11 && d1_len >= hlen + 6)
                        code = u16_at(d1, hlen + 4);
                    else if ((sub == 1 || sub == 3) && d1_len >= hlen + 4)
                        code = u16_at(d1, hlen + 2);
                    else if ((sub == 10 || sub == 12) && d1_len >= hlen + 2)
                        code = u16_at(d1, hlen);
                    if (cmd_len < 0x16) {
                        trace_event2("hip_tx_short", cmd_len, svif);
                        return;
                    }
                    struct nme_trace *t =
                        trace_event2("hip_mgmt_tx", code, ((unsigned)svif << 8) | fc0);
                    if (t) {
                        t->has_host_tag = true;
                        t->host_tag = u32_at(cmd, 0x12);
                        label_peer(t, d1 + 4); /* TX Address 1 */
                    }
                }
            }
        }
        return;
    }
    if (word(p, 2) != CSR_WIFI_SME_IFACEQUEUE)
        return;
    if (type == 0x8013 && u16_at(p, 0x12) == s.iface)
        trace_event2("peer_add_cfm", u16_at(p, 0x20), u32_at(p, 0x1c));
    else if (type == 0x8014 && u16_at(p, 0x12) == s.iface)
        trace_event("peer_del_cfm", u16_at(p, 0x14));
    else if (type == 0x8002 && u16_at(p, 0x12) == s.iface)
        trace_event("sme_port_cfg_cfm", u16_at(p, 0x14));
    else if (type == 0x8015 && u16_at(p, 0x12) == s.iface)
        label_peer(trace_event2("unexpected_frame_ind", 1, 0), (const uint8_t *)p + 0x14);
    else if (type == 0x8000) {
        uint16_t cmd_len = u16_at(p, 0x10), d1_len = u16_at(p, 0x20);
        const uint8_t *cmd = NULL, *d1 = NULL;
        memcpy(&cmd, (const char *)p + 0x18, sizeof cmd);
        memcpy(&d1, (const char *)p + 0x28, sizeof d1);
        if (!cmd || cmd_len < 2)
            return;
        uint16_t sig = u16_at(cmd, 0);
        uint16_t svif = cmd_len >= 0x10 ? u16_at(cmd, 0x0e) : 0;
        uint16_t res = cmd_len >= 0x12 ? u16_at(cmd, 0x10) : 0;
        if (sig == 0x0415) {
            if (res == 0 && svif != 0 && svif != 0xffff && !s.vif_index)
                s.vif_index = svif;
            trace_event2("hip_add_vif_cfm", res, svif);
        } else if (sig == 0x0335)
            trace_event2("hip_add_bss_cfm", res, svif);
        else if (sig == 0x0319)
            trace_event2("hip_add_tmpl_cfm", res, svif);
        else if (sig == 0x031d)
            trace_event2("hip_cfg_queue_cfm", res, svif);
        else if (sig == 0x0269)
            trace_event2("hip_setkeys_cfm", res, svif);
        else if (sig == 0x0339)
            trace_event2("hip_del_bss_cfm", res, svif);
        else if (sig == 0x0417)
            trace_event2("hip_del_vif_cfm", res, svif);
        else if (sig == 0x0111 && s.vif_index && svif == s.vif_index) {
            if (cmd_len < 0x1a) {
                trace_event2("hip_cfm_short", cmd_len, svif);
                return;
            }
            struct nme_trace *t = trace_event2("hip_ma_pkt_cfm", res, svif);
            if (t) {
                t->has_host_tag = true;
                t->host_tag = u32_at(cmd, 0x16);
            }
        } else if (sig == 0x011b && (!s.vif_index || svif == s.vif_index))
            trace_event2("hip_ma_pkt_err_ind", res, svif);
        else if (sig == 0x0113 && d1 && d1_len >= 24) {
            /* Packed 0113: timestamp +10..17, RX result +1c. Other CFMs use +10. */
            if (cmd_len < 0x1e) {
                trace_event2("hip_rx_short", cmd_len, svif);
                return;
            }
            uint16_t rx = u16_at(cmd, 0x1c);
            uint8_t fc0 = d1[0], fc1 = d1[1], sub = (uint8_t)((fc0 >> 4) & 0x0fu);
            bool phone_probe = fc0 == 0x40 && peers.configured && s.vif_index &&
                               svif == s.vif_index && !memcmp(d1 + 10, peers.phone, 6) &&
                               peers.phone_probe_rx < 8;
            if (phone_probe)
                ++peers.phone_probe_rx;
            if (phone_probe || ((fc0 & 0x0cu) == 0 && sub != 8 && sub != 5 && sub != 4)) {
                static const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
                unsigned hlen = (fc1 & 0x80u) ? 28u : 24u, code = 0, match = 0;
                if (d1_len >= 24 && s.have_mac) {
                    if (!memcmp(d1 + 4, s.ap_mac, 6))
                        match |= 1u;
                    else if (!memcmp(d1 + 4, bcast, 6))
                        match |= 2u;
                    if (!memcmp(d1 + 16, s.ap_mac, 6))
                        match |= 4u;
                }
                /* Preserve evidence for AP-addressed frames with an unexpected VIF.
     * Never label unrelated station traffic. */
                bool mapped = s.vif_index && svif == s.vif_index;
                if (!mapped && !(match & 5u))
                    return;
                if (rx)
                    code = 0x8000u | (rx & 0x7fffu);
                else if (sub == 11 && d1_len >= hlen + 4)
                    code = u16_at(d1, hlen + 2);
                else if ((sub == 10 || sub == 12) && d1_len >= hlen + 2)
                    code = u16_at(d1, hlen);
                struct nme_trace *t =
                    trace_event2(mapped ? "hip_mgmt_rx" : "hip_mgmt_rx_other_vif", code,
                                 ((match & 0x7u) << 24) | ((unsigned)svif << 8) | fc0);
                if (t) {
                    t->has_rx_result = true;
                    t->rx_result = rx;
                    label_peer(t, d1 + 10); /* RX Address 2 */
                }
            }
        }
    }
}
static void observe(uint16_t queue, uint16_t family, const void *p, bool reply)
{
    if (!inside || !atomic_load(&bound) || atomic_load(&retired) || !p)
        return;
    if (!pthread_equal(s.thread, pthread_self())) {
        fail("wrong_thread");
        return;
    }
    uint16_t type = word(p, 0);
    /* Pinned SME and NME event layouts. Only scalar diagnostics for this VIF. */
    if (reply && family == 0x407 &&
        (type == 0x8002 || type == 0x8003 || type == 0x8006 || type == 0x8007) &&
        word(p, 8) == s.tag && word(p, 3) == CSR_WIFI_SME_IFACEQUEUE) {
        if (type == 0x8003)
            trace_event("sme_connect_start", 1);
        if (type == 0x8002)
            trace_event("sme_media_status", ((const uint8_t *)p)[0x12]);
        if (type == 0x8006)
            trace_event("sme_sta_disconnect_cfm", word(p, 9));
        if (type == 0x8007)
            trace_event("sme_ap_error", word(p, 10));
    }
    if (!reply && family == 0x407 && type == 0x0004 && word(p, 8) == s.iface)
        trace_event("nme_sta_disconnect_req", u16_at(p, 0x18));
    if (reply && family == 0x404 && type == 0x800b && word(p, 8) == s.iface)
        trace_event("sme_setkeys_cfm", word(p, 9));
    if (!reply && family == 0x426 && type == 0x8004 && word(p, 8) == s.tag)
        trace_event("nme_media_status", ((const uint8_t *)p)[0x12]);
    if (family == 0x401 && s.started) {
        if (!reply && queue == CSR_WIFI_ROUTER_IFACEQUEUE && word(p, 8) == s.iface) {
            if (type == 0x0004)
                trace_event2("nme_port_cfg_req", u16_at(p, 0x14), u16_at(p, 0x16));
            else if (type == 0x0012)
                trace_event("m4_tx_req", 1);
        } else if (reply && u16_at(p, 0x12) == s.iface) {
            if (type == 0x8002)
                trace_event("nme_port_cfg_cfm", u16_at(p, 0x14));
            else if (type == 0x800f)
                trace_event("m4_ready_ind", 1);
            else if (type == 0x8010)
                trace_event("m4_tx_ind", u16_at(p, 0x1a));
        }
    }
    if (family == 0x400 && s.passed[0] && word(p, 8) == s.iface) {
        uint8_t h = ((const uint8_t *)p)[0x12];
        if (!reply && type == 2 && h == s.handle)
            trace_event("eapol_tx_req", h);
        if (reply && type == 0x8002)
            trace_event("eapol_tx_cfm", u16_at(p, 0x12));
        if (reply && type == 0x8003)
            trace_event2("eapol_rx_ind", h, u16_at(p, 0x14));
    }
    if (!reply && family == 0x426 && type == 0x8001) {
        uint32_t errors = 0;
        memcpy(&errors, (const char *)p + 0x38, 4);
        uint8_t length = ((const uint8_t *)p)[0x34];
        if (!s.started || s.stopping || s.metadata_copied || queue != s.owner ||
            word(p, 1) != family || word(p, 2) != s.owner ||
            word(p, 3) != CSR_WIFI_NME_IFACEQUEUE || word(p, 8) != s.tag || word(p, 9) || errors ||
            !length || length > 32) {
            fail("start_metadata");
            return;
        }
        s.metadata = (struct nme_lower_ap_metadata){.lifetime = s.life,
                                                    .generation = s.gen,
                                                    .interface_id = s.iface,
                                                    .ssid_length = length};
        memcpy(s.metadata.ssid, (const char *)p + 0x14, length);
        s.metadata_copied = true;
        return;
    }
    if (reply && family == 0x426 && (type == 1 || type == 2)) {
        if (word(p, 1) != family || word(p, 2) != CSR_WIFI_NME_IFACEQUEUE ||
            word(p, 3) != s.owner || word(p, 8) != s.tag) {
            fail("owner_header");
            return;
        }
        if (type == 1) {
            if (s.started)
                fail("duplicate_start");
            else
                s.started = true;
        } else {
            if (!s.started || s.stopping)
                fail("unexpected_stop");
            else
                s.stopping = true;
        }
        return;
    }
    if ((family != 0x400 && family != 0x407) ||
        !(reply ? (type == 0x8000 || type == 0x8001) : (type == 0 || type == 1)))
        return;
    unsigned index = (family == 0x407 ? 2 : 0) + (type & 1);
    uint16_t peer = family == 0x400 ? CSR_WIFI_ROUTER_IFACEQUEUE : CSR_WIFI_SME_IFACEQUEUE;
    if (!s.started || ((index == 1 || index == 3) && !s.stopping)) {
        fail("lower_order");
        return;
    }
    if (word(p, 1) != family) {
        fail("lower_family");
        return;
    }
    if (word(p, 8) != s.iface) {
        fail("lower_tag");
        return;
    }
    if (word(p, 2) != (reply ? CSR_WIFI_NME_IFACEQUEUE : peer) || (!reply && queue != peer)) {
        fail("lower_destination");
        return;
    }
    if (word(p, 3) != (reply ? peer : CSR_WIFI_NME_IFACEQUEUE)) {
        fail("lower_source");
        return;
    }
    if (!reply) {
        if (index == 0 && word(p, 10) != 0x888e) {
            fail("unexpected_ma_protocol");
            return;
        }
        if (s.issued[index]) {
            fail("duplicate_request");
            return;
        }
        if (index == 1 && (!s.done[0] || ((const uint8_t *)p)[0x12] != s.handle)) {
            fail("release_handle");
            return;
        }
        s.issued[index] = true;
        fact(index, false, 0, index == 1 ? s.handle : 0);
    } else {
        if (!s.issued[index] || s.done[index]) {
            fail("unexpected_reply");
            return;
        }
        s.done[index] = true;
        uint16_t status = word(p, index == 0 ? 10 : 9);
        s.passed[index] = status == 0;
        if (index == 0 && !status && ((const uint8_t *)p)[0x12] >= 8) {
            fail("invalid_subscribe_handle");
            return;
        }
        if (index == 0)
            s.handle = ((const uint8_t *)p)[0x12];
        fact(index, true, status, index == 0 ? s.handle : 0);
    }
}
NME_EXPORT uint8_t CsrSchedMessageGet(uint16_t *family, void **message)
{
    int incoming = errno;
    ensure();
    errno = incoming;
    uint8_t rc = get_original(family, message);
    int saved = errno;
    if (inside && rc && family && message)
        prior_use(*family, *message);
    if (!supported) {
        errno = saved;
        return rc;
    }
    if (atomic_load(&bound) && !atomic_load(&retired) && rc && family && message && *message) {
        if (inside) {
            if (++gets != 1)
                fail("multiple_get");
            observe(CSR_WIFI_NME_IFACEQUEUE, *family, *message, true);
        } else if (pthread_equal(s.thread, pthread_self())) {
            unsigned prev = trace_written;
            observe_sme_router(0, *family, *message, true);
            if (!waking && trace_written != prev && !atomic_load(&retired)) {
                waking = true;
                s.wake(s.context);
                waking = false;
            }
        }
    }
    errno = saved;
    return rc;
}
NME_EXPORT void CsrSchedMessagePut(uint16_t queue, uint16_t family, void *message)
{
    int saved = errno;
    ensure();
    prior_use(family, message);
    if (!supported) {
        errno = saved;
        put_original(queue, family, message);
        return;
    }
    unsigned prev = 0;
    bool check_sme = !inside && message && atomic_load(&bound) && !atomic_load(&retired) &&
                     pthread_equal(s.thread, pthread_self());
    if (check_sme) {
        prev = trace_written;
        observe_sme_router(queue, family, message, false);
    } else {
        observe(queue, family, message, false);
    }
    errno = saved;
    put_original(queue, family, message);
    if (check_sme && !waking && trace_written != prev && !atomic_load(&retired)) {
        saved = errno;
        waking = true;
        s.wake(s.context);
        waking = false;
        errno = saved;
    }
}
NME_EXPORT void CsrWifiNmeHandler(void **state)
{
    int saved = errno;
    ensure();
    if (!supported) {
        errno = saved;
        handler_original(state);
        return;
    }
    if (inside) {
        fail("nested_dispatch");
        errno = saved;
        handler_original(state);
        return;
    }
    inside = true;
    gets = 0;
    errno = saved;
    handler_original(state);
    saved = errno;
    inside = false;
    if (atomic_load(&bound) && !atomic_load(&fault) && pthread_equal(s.thread, pthread_self()) &&
        s.metadata_copied)
        s.metadata_ready = true;
    if (atomic_load(&bound) && !atomic_load(&retired) && pthread_equal(s.thread, pthread_self()) &&
        (s.count || trace_read != trace_written || (atomic_load(&fault) && !fault_reported))) {
        if (atomic_load(&fault))
            fault_reported = true;
        s.wake(s.context);
    }
    errno = saved;
}
#undef NME_EXPORT
