/*
 * iap2.c — iAP2 link + file-transfer wire protocol implementation.
 * See iap2.h for the byte-exact framing.
 */
#include "iap2.h"
#include <string.h>

uint8_t iap2_checksum(const uint8_t *buf, size_t len)
{
    uint8_t sum = 0;
    for (size_t i = 0; i < len; i++) {
        sum = (uint8_t)(sum + buf[i]);
    }
    return (uint8_t)(0 - sum); /* negate (two's complement) */
}

size_t iap2_packet(uint8_t *out, uint8_t control, uint8_t type, uint8_t seq,
                   uint8_t session_id, const uint8_t *payload, size_t plen)
{
    /* Wire header (verified in iAP2PacketCreate @ 0x80bd10):
     *   [0]=0xFF [1]=0x5A [2]=len_hi [3]=len_lo [4]=control [5]=type
     *   [6]=seq(1B) [7]=session_id [8]=hdr_cksum
     * length = 9 header + plen + 1 trailing cksum (trailing only if plen > 0). */
    uint16_t len = (uint16_t)(9 + plen + (plen ? 1 : 0));

    out[0] = 0xFF;
    out[1] = 0x5A;
    out[2] = (uint8_t)(len >> 8);
    out[3] = (uint8_t)(len & 0xFF);
    out[4] = control;
    out[5] = type;
    out[6] = seq;
    out[7] = session_id;
    out[8] = iap2_checksum(out, 8); /* checksum over header[0..7] */

    if (plen) {
        memcpy(out + 9, payload, plen);
        out[9 + plen] = iap2_checksum(payload, plen);
    }
    return (size_t)len;
}

size_t iap2_syn_payload(uint8_t *out)
{
    /* Negotiation params (11 §4). Defaults from iAP2LinkSetDefaultSYNParam. */
    out[0] = 0x01;                    /* link version */
    out[1] = 0x01;                    /* device type */
    out[2] = 0x00; out[3] = 0x80;     /* maxOutstandingPkts (BE) = 128  (>0x17) */
    out[4] = 0x03; out[5] = 0xe8;     /* maxPayloadLen (BE) = 1000        (>0x13) */
    out[6] = 0x00; out[7] = 0x00;     /* reserved                         (<=0x7ff5) */
    out[8] = 0x1e;                    /* max sessions = 30                (<=30) */
    out[9] = 0x01;                    /* reserved */
    /* session entries (3 B each): [session_id(!=0), type(<=2), options] */
    out[10] = 0x01; out[11] = 0x01; out[12] = 0x00;  /* session 1: file-transfer */
    out[13] = 0x02; out[14] = 0x02; out[15] = 0x00;  /* session 2: EA */
    return 16;
}

size_t iap2_ft_setup(uint8_t *out, uint8_t buf_id, uint32_t expected)
{
    out[0] = buf_id;
    out[1] = IAP2_FT_SETUP;
    /* 8-byte big-endian (uint32 promoted to uint64 to avoid shift UB) */
    uint64_t e = expected;
    for (int i = 0; i < 8; i++) {
        out[2 + i] = (uint8_t)(e >> (8 * (7 - i)));
    }
    return 10;
}

size_t iap2_ft_data(uint8_t *out, uint8_t buf_id, const uint8_t *data, size_t dlen)
{
    out[0] = buf_id;
    out[1] = IAP2_FT_DATA;
    if (data && dlen) {
        memcpy(out + 2, data, dlen);
    }
    return 2 + dlen;
}
