#ifndef GR86_PEER_H
#define GR86_PEER_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* From the authenticated pairing owner only. A broker route, display name,
 * iAP2 notification or Bonjour answer alone cannot establish this binding. */
typedef struct {
    uint64_t token, peer;
    uint32_t local_id;
    uint8_t bluetooth[6];
    uint64_t connection; /* Same live connection as the telephone event. */
} cp_pairing;

bool cp_bt_valid(const uint8_t address[6]);
bool cp_bt_matches(const uint8_t address[6], const uint8_t *text, size_t n);
/* Parse a bounded DNS-SD TXT record. Require exactly one id key. */
bool cp_txt_matches(const uint8_t address[6], const uint8_t *data, size_t size);
#endif
