#include "peer.h"

static int nibble(uint8_t ch)
{
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

bool cp_bt_valid(const uint8_t address[6])
{
    if (!address)
        return false;
    bool nonzero = false, nonff = false;
    for (size_t i = 0; i < 6; i++) {
        nonzero |= address[i] != 0;
        nonff |= address[i] != 255;
    }
    return nonzero && nonff;
}

bool cp_bt_matches(const uint8_t address[6], const uint8_t *text, size_t n)
{
    if (!cp_bt_valid(address) || !text || (n != 12 && n != 17))
        return false;
    uint8_t separator = n == 17 ? text[2] : 0;
    if (n == 17 && separator != ':' && separator != '-')
        return false;
    for (unsigned i = 0, j = 0; i < 6; i++) {
        if (i && separator && text[j++] != separator)
            return false;
        int hi = nibble(text[j++]), lo = nibble(text[j++]);
        if (hi < 0 || lo < 0 || (hi * 16 + lo) != address[i])
            return false;
    }
    return true;
}

bool cp_txt_matches(const uint8_t address[6], const uint8_t *data, size_t size)
{
    if (!data || size > UINT16_MAX)
        return false;
    bool matched = false;
    while (size) {
        size_t n = *data++;
        if (n > --size)
            return false;
        if (n >= 2 && (data[0] == 'i' || data[0] == 'I') && (data[1] == 'd' || data[1] == 'D') &&
            (n == 2 || data[2] == '=')) {
            if (matched || n < 4 || !cp_bt_matches(address, data + 3, n - 3))
                return false;
            matched = true;
        }
        data += n;
        size -= n;
    }
    return matched;
}
