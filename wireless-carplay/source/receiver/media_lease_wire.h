#ifndef GR86_MEDIA_LEASE_WIRE_H
#define GR86_MEDIA_LEASE_WIRE_H
#include <stdint.h>
#define GR86_MEDIA_MAGIC 0x474d4c31u
typedef struct {
    uint32_t magic, command, ifindex, reserved;
    uint64_t lifetime;
} gr86_media_packet;
_Static_assert(sizeof(gr86_media_packet) == 24, "local media packet ABI");
#endif
