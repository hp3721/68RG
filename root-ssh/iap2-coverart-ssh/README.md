LLM Generated...

# iAP2 Coverart Kit

> **WARNING:** DO NOT RUN THIS ON A REAL HEADUNIT IF YOU DO NOT KNOW WHAT YOU ARE DOING. OFFSETS NEED TO BE ADJUSTED PER HEADUNIT FIRMWARE REVISION.

**Vendor:** Denso Corporation  
**Affected Platform:** GR86-family infotainment head unit (Navigation ECU / `MSOC`, observed on USDM 2024 `TG1CMM`; other reported model IDs: `T41CMM`, `TJ1CMM`, `FG1CMM`)  
**Summary:** An out-of-bounds heap write in `iap2_service` can be chained with a large-bin routing primitive and a glibc 2.24 FSOP chain to invoke `system()` and enable unauthorized root SSH access (`TCP/5657`) and ICMP firewall rules without modifying offline update packages.

---

## Technical Summary

1. **Exploit Chain Overview (3 Primitives)**  
   - **F1 overflow:** Out-of-bounds linear heap write in `iap2_service` (triggered via iAP2 / cover-art transfer flow).
   - **Routing primitive:** Large-bin insertion corrupts `bk_nextsize` to point `_IO_list_all` at a controlled heap chunk header (replacing fixed `main_arena` unsorted-bin writes).
   - **FSOP chain (`glibc 2.24`):** Fake `FILE` structure and `_IO_str_jumps - 8` vtable trick bypass `IO_validate_vtable` during `exit()` / `_IO_flush_all_lockp` to call `system()` with the command buffer.

2. **Symbol & Offset Verification (`libc-2.24.so`)**  
   - Base `0x3890e00000` on-device (ASLR-randomized in harness/WSL; leak via unsorted-bin `fd` when testing).
   - Relative offsets matching the verified addresses: `main_arena` `0x398b00` (`0x3891198b00`), `_IO_list_all` `0x399500` (`0x3891199500`), `_IO_str_jumps` `0x395500` (`0x3891195500`), `system` `0x3f500` (`0x3890e3f500`). Note: earlier `119xxxx` / `e3f500` fragments in the notes were truncated low-order address slices, not a `0x280000` delta; verify `__malloc_hook` (`0x3891198af0`) against the exact `libc-2.24.so` build in use.

3. **Heap Grooming & `_chain` Fallback**  
   - Large-bin attack writes the chunk header (`data - 0x10`), overlapping `FILE` fields and requiring guard allocations (`> 0x90`, e.g., `0x200`) to prevent consolidation.
   - Linking a secondary fake `FILE` via `_chain` (`+0x68`) handles flush-condition differences between device and harness layouts.

4. **Post-Exploitation / Firewall Effect**  
   - Payload inserts `ACCEPT` rules at the head of `INPUT` for `TCP/5657` and ICMP (in-memory/runtime state; re-check persistence across full power cycles).

---

## Allocator & State-Desync Mechanics (`libipod-iap2-linklayer.so`)

- **Allocator wrapper:** File-transfer buffers use the type-0 `malloc`/`free` pool wrapper (`iAP2BuffPoolGet` / `iAP2BuffPoolReturn`) without extra packet framing overhead (`malloc(data_len - 2)` for data; `0x60`-byte context).
- **Counter desync:** On the streaming receive path (`flag & 0x2` set, `data[1]` high bit clear), the realloc branch replaces the buffer without resetting the `received` counter, allowing a stale-remainder calculation to trigger a linear heap write past the buffer.
- **Heap layout & arena context:** Static tracing indicates the file-transfer context, send-packet buffer, and data buffer precede the arena top chunk on the transfer thread, making adjacent heap corruption plausible depending on runtime arena state.

---

## Observed Hardware & Harness Behavior

- **Harness Verification:** `dsmedia/harness/fsop_full.c` (`gcc -no-pie -nostdlib -fno-builtin`, executed via `ld-2.24.so`) reproduces the routing and FSOP execution path against `libc-2.24.so`.
- **On-Device Delta:** Remaining integration maps the F1 overflow's exact heap layout in `iap2_service`; failed attempts generally clear from RAM after a power-off/restart cycle.

---

## Operational & Safety Notes

- **Memory vs. flash risk:** RAM-only exploit attempts carry lower persistent-flash risk than direct firmware flashing, though malformed heap states can still crash or hang `iap2_service` or the head unit.
- **Environment caveats:** Prelinked base assumptions differ between WSL/harness runs and target hardware; always verify `libc` base and offsets for the build under test.

---

## Reproduction Artifacts

No firmware binaries, stock dealer zips, or private keys are included in this.