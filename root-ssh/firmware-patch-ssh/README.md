LLM Generated...

# Firmware Patch Kit

![screenshot showing root ssh access into physical head unit](docs/images/headunit-ssh.png)

**Vendor:** Denso Corporation  
**Affected Platform:** GR86-family infotainment head unit (Navigation ECU / `MSOC`, observed on A14 US model `TG1CMM`; other reported model IDs: `T41CMM`, `TJ1CMM`, `FG1CMM`)  
**Summary:** An offline dealer-USB `ALLUPD-NAVI.pkg` firmware package can be modified to enable unauthorized root SSH access (`TCP/5657`) and persist firewall rules across reboot/update cycles without RSA signature verification.

---

## Technical Summary

1. **Missing Signature Enforcement on Offline Updates**  
   Offline update validation relies on CRC32 and header/version checks rather than enforcing cryptographic signatures (`sign_size == 0` leaves RSA verification dormant), allowing modified `ALLUPD-NAVI.pkg` packages to be accepted through the dealer Software Update workflow.

2. **Version / Combination Check Bypass & Force-Update Path**  
   - The updater's combination check requires matching bumped version strings across `NAVIQRFS`, `NAVILRFS`, and `NAVIHVOS` (compared via `strncmp` on bytes `[6:13]`, e.g., `TG1CMM160-980` → `TG1CMM160-981`). Mixed-version packages are suppressed and do not show `MSOC` in the menu.
   - An observed `Rpmc_judge_SDforce_update` check in `soft_vup` reportedly bypasses standard version comparison if a section version is set to 32 `Z` characters.

3. **Host Firewall Override / Persistence**  
   Although `ipt_rules.v4` and `ipt_rules_dn.v4` exist on disk (`eth_wifi`, `ppp0`, `eth_inter`), runtime filtering is applied via `/etc/sysconfig/libiptc-so_set_replace.blob` (`tcf_network_manager` / `libiptc`, after `firewall.service`). A systemd unit (`gr86-ssh-firewall.service`) can periodically re-insert `ACCEPT` rules for `TCP/5657` and ICMP at the head of `INPUT` (~15 s interval) to override reloads.

4. **Rootfs Modification Scope**  
   A proof-of-concept patch script (`build_rootssh.py`) modifies an extracted Linux root image prior to repackaging and `HASHLISTEX.DAT` CRC32 recalculation:
   - `/etc/ssh/sshd_config` (`PermitRootLogin yes`, `AuthorizedKeysFile .ssh/authorized_keys`)
   - `/home/root/.ssh/authorized_keys` (mode `0600`)
   - `/usr/bin/gr86-ssh-firewall.sh` and `gr86-ssh-firewall.service` (enabled under `multi-user.target.wants`)
   - Section version strings and in-image version metadata (optional `--no-image-version` flag)

---

## Observed Updater & Hardware Behavior

- **Software Update Menu Flow:** Hidden dealer/service menu (hold left+right skip, press volume knob/mute 6 times) → Plug in NTFS USB containing `REPRO_MNG.csv` and `MSOC/<model>/ALLUPD-NAVI.pkg` → Software Update. Lists `MSOC`, V-CPU, DSP, Radio Tuner, CID, and SXM; disables info bar, climate controls, and Home if available during update.
- **Post-Update & Network Details:** `"Software setup initialization complete"` indicates a held post-update state you to shutoff and restart your car to reboot the headunit. Background partition mirroring must finish before another update. DHCP hostname/OUI observed on LAN client: `gr-mrb-64`, Denso MAC `00:C0:59:*`.

---

## Operational & Safety Notes

- **Dual-slot behavior & bricking risk:** Updates target the inactive partition and mirror on subsequent boot/sync cycles; no same-version rollback path was observed during testing, and malformed images can render the head unit inoperable.
- **Transport / media constraints:** Dealer packages (~4.34 GB) exceed FAT32 limits and require NTFS USB media (no exFAT).

---

## Recommended Remediations

- **Enforce cryptographic signature verification:** Reject packages where `sign_size == 0` or signature verification fails, and bind verification to hardware-rooted keys before staging to the inactive slot.
- **Harden rollback & version policy:** Restrict or remove undocumented force-update sentinels (such as 32-character override strings) in production builds, and enforce monotonic anti-rollback checks across all partitions atomically.
- **Lock down management interfaces & firewalling:** Ensure SSH (`root` login and non-standard ports) is disabled/removed in production images, and verify that `libiptc` policy state cannot be externally re-ordered by unprivileged services.
- **Audit update-staging integrity:** Validate `HASHLISTEX.DAT` and per-partition digests inside the verified trust boundary prior to slot mirroring.

---

## Reproduction Artifacts

No firmware binaries, stock dealer zips, or private keys are included in this. The included tooling consists of:
- `build_rootssh.py` (package parser, rootfs patcher, rebuild/wrapper; auto-generates `out/gr86_ssh_key` if no `--pubkey` or `payload/authorized_keys` is supplied)
- `payload/sshd_config`, `payload/gr86-ssh-firewall.sh`, `payload/gr86-ssh-firewall.service`