/* Local Bluetooth route notifications. The broker's
 * device ID never leaves the observing application. */
#ifndef GR86_IAP_ROUTE_H
#define GR86_IAP_ROUTE_H
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/un.h>

enum { GR86_ADD = 1, GR86_SUBMITTED, GR86_WITHDRAW };
struct gr86_offer {
    uint64_t number;
    uint32_t action;
    uint8_t local[6], remote[6];
};
_Static_assert(sizeof(struct gr86_offer) == 24, "A14 route notification ABI");

#define GR86_IAP_ROUTE_NAME "gr86.a14.iap-route.v1"
static const struct sockaddr_un gr86_local = {.sun_family = AF_UNIX,
                                              .sun_path = "\0" GR86_IAP_ROUTE_NAME};
#define GR86_NAME_LEN                                                                              \
    (offsetof(struct sockaddr_un, sun_path) + sizeof("\0" GR86_IAP_ROUTE_NAME) - 1)
#endif
