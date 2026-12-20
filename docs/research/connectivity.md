# Connectivity

## Projection and radio

[V] The inspected platform includes wired phone-projection services and a CSR UniFi SDIO Wi-Fi driver. Firmware evidence does not establish a complete wireless CarPlay or Android Auto session on a physical unit.

[V] The examined production configuration does not expose a stock wireless CarPlay handoff path. Factory Wi-Fi test material is separate from the consumer boot path and its documented setup conflicts with Bluetooth use.

[GAP] Wireless projection on target hardware, radio coexistence, and a supported station or access-point configuration remain unverified.

## USB Ethernet evidence

[V] In the US v14 emulator, a generic USB Ethernet device enumerated and bound the `cdc_ether` driver. The sampled interface remained administratively down with no IPv4 address.

[V] The same review observed an SSH protocol banner only through guest loopback. It did not establish physical USB networking, authentication, file transfer, or persistent write access.

## 68RG boundary

[V] The repository's [firmware-patch README](../../root-ssh/firmware-patch-ssh/README.md) and [iAP2 cover-art README](../../root-ssh/iap2-coverart-ssh/README.md) are the 68RG-authoritative references for their existing material. This document does not duplicate access payloads, credentials, or exploit steps.

## Sources

- `Toyobaru-Open-Headunit@373da28d559b0ccbb90804a8a45db90e5d91f050`: `research/connectivity/projection/README.md` and `usb/README.md`.
- `Toyobaru-findings-sync@91b10f230346693cc47b998fb811220e22232214`: `docs/hardware/README.md` and `wireless-aa/README.md`.
- `gr86-usb-ethernet-evidence-review/report.md`: SHA-256 `BAEFA80023D8B84EA62120CE819E652FC087BB0DA37624A358BC87039278F2AF`.
