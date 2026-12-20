/* Bounded iAP2 link setup only. No accessory identity or signing. */
#ifndef GR86_FIRST_REQUEST_H
#define GR86_FIRST_REQUEST_H
#include <stdint.h>
#include <string.h>

static int valid_sum(const uint8_t *p,unsigned n)
{
    uint8_t s=0;
    while (n--) s+=*p++;
    return !s;
}

static int header_ok(const uint8_t *p,unsigned n,uint8_t flags)
{
    return p[0]==255 && p[1]==0x5a && !p[2] && p[3]==n && p[4]==flags && valid_sum(p,9);
}

static int valid_syn(const uint8_t *p,unsigned n,uint8_t flags)
{
    return n>=20 && n<=32 && (n-20)%3==0 && header_ok(p,n,flags) && !p[7] &&
           p[9]==1 && valid_sum(p+9,n-9);
}

/* After our link ACK, the peer may retransmit the already accepted SYN/ACK.
 * Accept only a byte-for-byte repeat of that validated frame. */
static inline int repeated_syn_reply(const uint8_t *candidate,unsigned candidate_n,
                              const uint8_t *accepted,unsigned accepted_n)
{
    return candidate_n==accepted_n && valid_syn(candidate,candidate_n,0xc0) &&
           !memcmp(candidate,accepted,accepted_n);
}

static int first_request(const uint8_t *p,uint8_t phone_seq,uint8_t accessory_seq)
{
    return header_ok(p,16,0x40) && p[5]==(uint8_t)(phone_seq+1) &&
           p[6]==accessory_seq && p[7]==10 && !memcmp(p+9,"\x40\x40\0\x06",4) &&
           (p[13]==0xaa || p[13]==0x1d) && !p[14] && valid_sum(p+9,7);
}
#endif
