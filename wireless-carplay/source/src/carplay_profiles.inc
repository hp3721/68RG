/* TEL bridge only, libwccm 0e67e6943a. The three selectors read a profile
 * list before applying native pending/connected/invalid masks. Offer the
 * same permutation on every re-entry, including failed-profile callbacks.
 * Never change BTMC work, manufacture an iAP request or drive a timer. */
enum { CP_REG, CP_SELECT, CP_AUTO, CP_PATHS, CP_IAP = 0x80, CP_ALLOWED = 0xb9 };
static void *(*cp_async)(void), *(*cp_sync)(void);
static void (*cp_target)(void **);
static uintptr_t cp_pc[CP_PATHS];
typedef int (*cp_dispatch)(const void *);
static cp_dispatch cp_hfp, cp_avp, cp_pbap, cp_iap;
/* Non-escaping reads in these three functions only. Separate per-thread
 * storage per path. No callbacks use these addresses as work handles. */
static _Thread_local _Alignas(8) unsigned char cp_view[CP_PATHS][72]
    __attribute__((tls_model("initial-exec")));

static void cp_resolve(void)
{
    cp_async = dlsym(RTLD_NEXT, "btmc_get_async_api_work");
    cp_sync = dlsym(RTLD_NEXT, "Btmc_get_sync_api_work");
    cp_target = dlsym(RTLD_NEXT, "btmc_get_atcon_target_info");
    cp_hfp = dlsym(RTLD_NEXT, "btmc_req_hfp_connect");
    cp_avp = dlsym(RTLD_NEXT, "btmc_req_avp_connect");
    cp_pbap = dlsym(RTLD_NEXT, "btmc_req_pbap_connect");
    cp_iap = dlsym(RTLD_NEXT, "btmc_req_iap_connect");
    if (!cp_sync)
        return;
    uintptr_t base = (uintptr_t)cp_sync - 0x1369f0;
    if ((uintptr_t)cp_async != base + 0x136b10 || (uintptr_t)cp_target != base + 0x151750 ||
        (uintptr_t)dlsym(RTLD_NEXT, "btmc_regcon_req_connect_profile") != base + 0x16a0f0 ||
        (uintptr_t)dlsym(RTLD_NEXT, "btmc_consel_req_connect_profile") != base + 0x158d10 ||
        (uintptr_t)dlsym(RTLD_NEXT, "btmc_atcsel_req_connect_profile") != base + 0x140600)
        return;
    cp_pc[CP_REG] = base + 0x16a120;
    cp_pc[CP_SELECT] = base + 0x158d66;
    cp_pc[CP_AUTO] = base + 0x140640;
}

static void cp_note(unsigned code, unsigned detail)
{
    if (atomic_flag_test_and_set(&bt_busy)) {
        atomic_fetch_add(&bt_lost, 1);
        return;
    }
    bt_record(code, detail);
    atomic_flag_clear(&bt_busy);
}

/* Only exact, disjoint, one-bit plans. Decline alternatives, implicit
 * dependencies, unrelated profiles, already-first and singleton plans. */
static bool cp_iap_first(uint16_t *order, unsigned count, unsigned wanted)
{
    unsigned seen = 0, at = 0;
    if (count < 2 || count > 5 || !(wanted & CP_IAP) || (wanted & ~CP_ALLOWED))
        return false;
    for (unsigned i = 0; i < count; i++) {
        unsigned bit = order[i];
        if (!bit || (bit & (bit - 1)) || (seen & bit))
            return false;
        if (bit == CP_IAP)
            at = i;
        seen |= bit;
    }
    if (!at || seen != wanted)
        return false;
    for (unsigned i = at; i; i--)
        order[i] = order[i - 1];
    order[0] = CP_IAP;
    return true;
}

static void *cp_plan(unsigned path, uintptr_t pc, void *work)
{
    if (!work || !pc || pc != cp_pc[path])
        return work;
    const unsigned char *p = work;
    bool automatic = path == CP_AUTO;
    unsigned offset = automatic ? 12 : 28;
    uint32_t count;
    uint16_t wanted, order[5] = {0};
    memcpy(&count, p + (automatic ? 48 : 60), 4);
    memcpy(&wanted, p + (automatic ? 44 : 26), 2);
    if (count > 0 && count <= 5)
        memcpy(order, p + offset, count * 2);
    unsigned first = order[0];
    bool move = cp_iap_first(order, count, wanted);
    cp_note(0x26000 + path, (wanted & 0x1ffu) | ((first & 0x1ffu) << 9) |
                                ((count <= 9 ? count : 15) << 18) | (move ? 1u << 22 : 0));
    if (!move)
        return work;
    unsigned char *view = cp_view[path];
    memcpy(view, p, automatic ? 60 : 68);
    memcpy(view + offset, order, count * 2);
    return view;
}

#define CP_EXPORT __attribute__((visibility("default"), noinline))
#define CP_GETTER(name, fn, path)                                                                  \
    CP_EXPORT void *name(void)                                                                     \
    {                                                                                              \
        int saved = errno;                                                                         \
        pthread_once(&g_resolve_once, resolve_symbols);                                            \
        if (!fn)                                                                                   \
            _exit(126);                                                                            \
        errno = saved;                                                                             \
        void *work = fn();                                                                         \
        saved = errno;                                                                             \
        work = cp_plan(path, (uintptr_t)__builtin_return_address(0), work);                        \
        errno = saved;                                                                             \
        return work;                                                                               \
    }
CP_GETTER(btmc_get_async_api_work, cp_async, CP_REG)
CP_GETTER(Btmc_get_sync_api_work, cp_sync, CP_SELECT)

CP_EXPORT void btmc_get_atcon_target_info(void **out)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!cp_target)
        _exit(126);
    errno = saved;
    cp_target(out);
    saved = errno;
    uintptr_t pc = (uintptr_t)__builtin_return_address(0);
    if (out && pc && pc == cp_pc[CP_AUTO])
        *out = cp_plan(CP_AUTO, pc, *out);
    errno = saved;
}

/* Record only profile kind and acceptance at the stock outbound boundary. */
#define CP_REQUEST(name, fn, bit)                                                                  \
    CP_EXPORT int name(const void *peer)                                                           \
    {                                                                                              \
        int saved = errno;                                                                         \
        pthread_once(&g_resolve_once, resolve_symbols);                                            \
        if (!fn)                                                                                   \
            _exit(126);                                                                            \
        errno = saved;                                                                             \
        int result = fn(peer);                                                                     \
        saved = errno;                                                                             \
        cp_note(0x26100 | bit, result == 0);                                                       \
        errno = saved;                                                                             \
        return result;                                                                             \
    }
CP_REQUEST(btmc_req_hfp_connect, cp_hfp, 1)
CP_REQUEST(btmc_req_avp_connect, cp_avp, 32)
CP_REQUEST(btmc_req_pbap_connect, cp_pbap, 8)
CP_REQUEST(btmc_req_iap_connect, cp_iap, 128)
#undef CP_REQUEST
#undef CP_GETTER
#undef CP_EXPORT
