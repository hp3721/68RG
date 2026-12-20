/*
 * iap2.h — iAP2 link + file-transfer wire protocol (GR86 A14, USB media path)
 *
 * Byte-exact, reverse-engineered from libipod-iap2-linklayer.so (A14 US).
 * References: dsmedia/11-iap2-link-layer.md, dsmedia/10-esp32-trigger-spec.md,
 * dsmedia/06-f1-proof.md.
 */
#pragma once

#include <stdint.h>
#include <stddef.h>

/* ---- link control byte (header[4]) ---- */
#define IAP2_CTRL_DATA    0x00  /* plain data packet */
#define IAP2_CTRL_SYN     0x80
#define IAP2_CTRL_SYNACK  0xC0
#define IAP2_CTRL_ACK     0x40
#define IAP2_CTRL_EAK     0x60
#define IAP2_CTRL_RST     0x10

/* ---- session id (header[7], verified: iAP2LinkActionHandleData reads [hdr+0x7]) ---- */
#define IAP2_SESS_DEVICE        0
#define IAP2_SESS_FILETRANSFER  1
#define IAP2_SESS_EA            2

/* ---- file-transfer message type (payload[1]) ---- */
#define IAP2_FT_DATA   0x00
#define IAP2_FT_SETUP  0x04

/* 8-bit additive checksum, two's-complement negated (sum + cksum == 0 mod 256). */
uint8_t iap2_checksum(const uint8_t *buf, size_t len);

/*
 * Build a link packet into out (caller provides >= 9 + plen + 1 bytes).
 * Returns the total packet length (= 9 + plen + (plen ? 1 : 0)).
 */
size_t iap2_packet(uint8_t *out, uint8_t control, uint8_t type, uint8_t seq,
                   uint8_t session_id, const uint8_t *payload, size_t plen);

/* Build the SYN/SYN-ACK negotiation payload (link params + session table).
 * Returns payload length. */
size_t iap2_syn_payload(uint8_t *out);

/* ---- file-transfer (F1) trigger payloads ---- */

/* SETUP: [buf_id][type=SETUP][expected len, 8-byte BE]. Returns payload length. */
size_t iap2_ft_setup(uint8_t *out, uint8_t buf_id, uint32_t expected);

/* DATA: [buf_id][type=DATA][data...]. Returns payload length. */
size_t iap2_ft_data(uint8_t *out, uint8_t buf_id, const uint8_t *data, size_t dlen);
