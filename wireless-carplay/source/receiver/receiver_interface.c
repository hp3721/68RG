/* A14 CarPlay-only wireless interface classification hook for CSR6030 secondary VIF.
 * Stock SocketGetInterfaceInfo classifies non-"wlan*" interfaces as transport 1 (wired).
 * Promote transport 1 -> 2 ONLY when gr86-ap-owner attests that the queried interface
 * is its active secondary AP virtual interface (matching name, ifindex, MAC, and MASTER).
 * Never promotes primary station eth_wifi, loopback, eth_debug, or wired USB cplay*. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef int (*stock_info)(int, const char *, void *, void *, void *, void *, void *, void *, void *,
                          void *);

__attribute__((weak, visibility("default"))) extern bool
gr86_ap_owner_confirms_interface(const char *name, uint32_t index);

static bool candidate_secondary_ap_name(const char *name)
{
    if (!name || !name[0])
        return false;
    size_t len = strnlen(name, IFNAMSIZ);
    if (!len || len >= IFNAMSIZ)
        return false;
    if (!strcmp(name, "lo") || !strcmp(name, "eth_wifi") || !strcmp(name, "eth_debug") ||
        !strncmp(name, "cplay", 5)) {
        return false;
    }
    return true;
}

__attribute__((visibility("default"))) int
SocketGetInterfaceInfo(int fd, const char *requested_name, void *actual_name, void *actual_index,
                       void *mac, void *flags, void *address, void *router, void *reserved,
                       void *transport)
{
    stock_info original = (stock_info)dlsym(RTLD_NEXT, "SocketGetInterfaceInfo");
    if (!original || original == SocketGetInterfaceInfo)
        return -1;
    int result = original(fd, requested_name, actual_name, actual_index, mac, flags, address,
                          router, reserved, transport);
    if (result || !transport)
        return result;

    /* HTTPConnectionStart supplies output name/index; BonjourBrowser passes
     * an input name, null output pointers, and fd=-1. Support both forms. */
    const char *name = actual_name ? (const char *)actual_name : requested_name;
    if (*(uint32_t *)transport != 1 || !candidate_secondary_ap_name(name))
        return result;

    uint32_t index = 0;
    if (actual_index)
        memcpy(&index, actual_index, sizeof index);
    else
        index = if_nametoindex(name);

    if (index && gr86_ap_owner_confirms_interface &&
        gr86_ap_owner_confirms_interface(name, index)) {
        *(uint32_t *)transport = 2;
    }
    return result;
}
