#ifndef GR86_DISPLAY_NAME_H
#define GR86_DISPLAY_NAME_H
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
/* Bounded AirPlay name. Reject controls, invalid/truncated UTF-8, surrogates
 * and bidi overrides. Never use a display name as an identity. */
static inline bool gr86_displayable(const char name[128])
{
    const unsigned char *s = (const unsigned char *)name;
    const unsigned char *end = memchr(s, 0, 128);
    if (!end)
        return false;
    bool text = false;
    while (s < end) {
        unsigned c = *s++, extra = 0, min = 0;
        if (c >= 0xf0 && c <= 0xf4) {
            extra = 3;
            min = 65536;
            c &= 7;
        } else if (c >= 0xe0 && c <= 0xef) {
            extra = 2;
            min = 2048;
            c &= 15;
        } else if (c >= 0xc2 && c <= 0xdf) {
            extra = 1;
            min = 128;
            c &= 31;
        } else if (c >= 128)
            return false;
        for (unsigned i = 0; i < extra; i++) {
            if (s == end || (*s & 0xc0) != 0x80)
                return false;
            c = (c << 6) | (*s++ & 63);
        }
        if (c < min || c < 32 || (c >= 127 && c <= 159) || c > 0x10ffff ||
            (c >= 0xd800 && c <= 0xdfff) || (c >= 0x2028 && c <= 0x202e) ||
            (c >= 0x2066 && c <= 0x2069))
            return false;
        if (c != 32)
            text = true;
    }
    return text;
}
struct gr86_label {
    uint64_t serial;
    uint8_t remote[6];
    char name[128];
};
#endif
