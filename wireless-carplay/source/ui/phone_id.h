#ifndef GR86_PHONE_ID_H
#define GR86_PHONE_ID_H
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
/* USB device IDs only. Modern iPhones may insert a dash after eight
 * digits. Never compare nicknames, partial strings or accessory serials. */
static inline bool gr86_phone_id(char out[41], const char *src, size_t length)
{
    char id[41] = {0};
    size_t n = 0;
    unsigned nonzero = 0, nonf = 0;
    if (!src || (length != 24 && length != 25 && length != 40))
        return false;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = src[i];
        if (length == 25 && i == 8) {
            if (c != '-')
                return false;
            continue;
        }
        if (c >= 'a' && c <= 'f')
            c -= 'a' - 'A';
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')))
            return false;
        nonzero |= c != '0';
        nonf |= c != 'F';
        id[n++] = (char)c;
    }
    if (!nonzero || !nonf)
        return false;
    memcpy(out, id, sizeof id);
    return true;
}
#endif
