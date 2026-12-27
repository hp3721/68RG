#ifndef GR86_SESSION_START_H
#define GR86_SESSION_START_H
#include "../receiver/endpoint.h"
#include "peer.h"
#include "wifi.h"

static inline unsigned read_word(const uint8_t *p)
{
    return 256u * p[0] + p[1];
}

/* Return -1 for malformed, 0 for absent/disabled and 1 for an explicit
 * positive wireless group. Ignore unknown, well-framed extension tags. */
static inline int wireless_offer(const uint8_t *p, size_t n, const uint8_t remote[6])
{
    if (n < 6 || memcmp(p, "@@", 2) || read_word(p + 2) != n || read_word(p + 4) != 0x4300)
        return -1;
    int result = 0;
    bool group = false, available = false, identity = false;
    for (size_t i = 6; i < n;) {
        if (n - i < 4)
            return -1;
        unsigned len = read_word(p + i);
        if (len < 4 || len > n - i)
            return -1;
        if (read_word(p + i + 2) == 1) {
            if (group)
                return -1;
            group = true;
            for (size_t j = i + 4; j < i + len;) {
                if (i + len - j < 4)
                    return -1;
                unsigned k = read_word(p + j), id = read_word(p + j + 2);
                if (k < 4 || k > i + len - j)
                    return -1;
                if (id == 0) {
                    if (available || k != 5 || p[j + 4] > 1)
                        return -1;
                    available = true;
                    result = p[j + 4];
                } else if (id == 1) {
                    if (identity || k < 5 || p[j + k - 1] ||
                        !cp_bt_matches(remote, p + j + 4, k - 5))
                        return -1;
                    identity = true;
                }
                j += k;
            }
        }
        i += len;
    }
    return result;
}

struct start_buffer {
    uint8_t *p;
    size_t n, cap;
};
static inline void put_word(uint8_t *p, unsigned x)
{
    p[0] = x >> 8;
    p[1] = x;
}
static inline bool start_field(struct start_buffer *b, unsigned tag, const void *p, size_t n)
{
    if (b->cap - b->n < 4 || n > b->cap - b->n - 4)
        return false;
    put_word(b->p + b->n, n + 4);
    put_word(b->p + b->n + 2, tag);
    memcpy(b->p + b->n + 4, p, n);
    b->n += 4 + n;
    return true;
}
static inline size_t start_frame(const cp_wifi_ap *ap, const struct receiver_info *r,
                                 const uint8_t local[6], uint8_t *p, size_t cap)
{
    if (cap < 10 || !receiver_valid(r) || !cp_bt_matches(local, (const uint8_t *)r->device, 17) ||
        ap->channel != 6)
        return 0;
    /* The selected AP owner attests 10.0.0.1/24 and WPA2 on this generation.
     * The A14 TXT advertises pi. Use the MIB2Q profile for field 4. */
    const uint8_t port[] = {0, 0, r->port >> 8, r->port}, security = 2;
    struct start_buffer b = {p, 10, cap};
    if (!start_field(&b, 0, ap->ssid, strlen(ap->ssid) + 1) ||
        !start_field(&b, 1, ap->passphrase, strlen(ap->passphrase) + 1) ||
        !start_field(&b, 2, &ap->channel, 1) ||
        !start_field(&b, 3, "10.0.0.1", sizeof "10.0.0.1") || !start_field(&b, 4, &security, 1))
        return 0;
    put_word(p + 6, b.n - 6);
    put_word(p + 8, 1);
    if (!start_field(&b, 2, port, 4) || !start_field(&b, 3, r->device, 18) ||
        !start_field(&b, 4, r->pi, 37) || !start_field(&b, 5, r->version, strlen(r->version) + 1))
        return 0;
    memcpy(p, "@@", 2);
    put_word(p + 2, b.n);
    put_word(p + 4, 0x4301);
    return b.n;
}
#endif
