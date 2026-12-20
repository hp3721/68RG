# GR86 A14 — spoofed-iPhone USB trigger (ESP32-S3)

Presents a **USB iPod (Apple VID `05ac`) with an iAP2 vendor interface**, performs
the iAP2 link handshake, then fires the **F1 file-transfer heap overflow** against
the head unit's `iap2_service` (running as **root**) — the unauthenticated
media→iPod attack path. Target firmware: **A14 US** (`TG1CMM160-98x`).

> This is the trigger/primitive stage. The post-overflow RCE payload (heap groom +
> fixed-libc redirect, see `dsmedia/14-relative-exploit-research.md`) is the next
> layer and is added once its final constants are nailed.

## Hardware

- **LilyGo T-Dongle S3** (ESP32-S3, native USB OTG).
- Plug its USB-C directly into the head unit's USB **host** port (the same port the
  dealer-update stick used). The board is the "phone" on the media→iPod path.

## Build (ESP-IDF 5.x)

```sh
# one-time
idf.py set-target esp32s3
# ensure esp_tinyusb component is available (see "Component" below)
idf.py build
idf.py -p <COM_PORT> flash monitor
```

**Component:** the project uses `esp_tinyusb`. In ESP-IDF 5.0–5.1 it's a managed
component; add `main/idf_component.yml`:

```yaml
dependencies:
  esp_tinyusb: "^1.4.0"
```

or run `idf.py add-dependency "esp_tinyusb^1.4.0"`. In ESP-IDF ≥ 5.2 the
`esp_tinyusb` component ships with the framework — no extra step.

## What it does (byte-exact, reverse-engineered)

1. Enumerates as `05ac:12a8` ("iPod"), vendor interface class `0xFF`/subclass `0xF0`,
   2 bulk endpoints (64-byte full-speed).
2. iAP2 link handshake: waits for the head unit's **SYN** (`0x80`), replies
   **SYN-ACK** (`0xC0`) carrying the negotiation params + session table, awaits
   **ACK** (`0x40`).
3. On session 1 (file-transfer), sends:
   - `SETUP` (buf 1, type `0x04`, expected = 0x200)
   - two 1-byte `DATA` chunks (each re-`malloc`s the ft buffer; the received counter
     goes stale)
   - final `DATA` chunk of `expected` bytes → `memcpy(buf+2, data, expected-2)` into
     a 1-byte chunk → **controlled ~510-byte heap overflow** in root `iap2_service`.

Wire framing (verified in `iAP2PacketCreate @ 0x80bd10`):

```
[0]=0xFF [1]=0x5A [2]=len_hi [3]=len_lo [4]=control [5]=type
[6]=seq(1B) [7]=session_id [8]=hdr_cksum | payload | payload_cksum
```

- `length = 9 + payload_len + 1` (trailing checksum only when payload non-empty)
- checksum = 8-bit additive, two's-complement negated (`sum + cksum == 0`)

## Iteration points (verify against the head unit's DLT log on first run)

These are the values static RE could not fully pin — all isolated to constants at the
top of the source or in `iap2.c`:

| # | What | Where | Current guess |
|---|---|---|---|
| 1 | header `type` byte (`[5]`) | `send_packet()` call sites | `0x00` |
| 2 | session-entry `type`/`options` in SYN | `iap2_syn_payload()` | `[1,1,0] [2,2,0]` |
| 3 | who initiates SYN (host vs device) | `main.c` state machine | host-first; device waits |
| 4 | USB interface subclass | `usb_descriptors.c` | `0xF0` (Apple iAP2) |
| 5 | link max payload (limits F1 `expected`) | `TRIGGER_EXPECTED` | 0x200 (512), ≤ 1000 |

The head unit logs an invalid SYN via `iAP2LinkIsValidSynParam` (`0x389d806430`), so
each of these is a cheap DLT-log check, not a guess-and-pray.

## Success signal

- On the head unit's serial/DLT console: `iap2_service` segfault / heap-corruption
  abort (the F1 overflow), and/or the process restarting via systemd.
- If you already have SSH (dealer-USB route): `pidof iap2_service` changes / the
  process uptime resets after the trigger.

## Files

```
main/
  main.c               USB init + link state machine + F1 trigger
  iap2.c/.h           link framing, checksum, SYN payload, file-transfer payloads
  usb_descriptors.c/.h VID 05ac / iAP2 vendor interface / bulk EPs
  tusb_config.h       TinyUSB config
```

Cross-refs: `dsmedia/06-f1-proof.md`, `dsmedia/10-esp32-trigger-spec.md`,
`dsmedia/11-iap2-link-layer.md`, `dsmedia/14-relative-exploit-research.md`.
