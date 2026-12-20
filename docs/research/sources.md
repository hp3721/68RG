# Research sources and exclusions

## Source precedence

The 68RG provenance snapshot is authoritative when research conflicts about access, update packages, or emulator behavior:

- Extracted source snapshot: `reference/68rg/hp3721-68RG-71ef6e1`
- Provenance archive: `reference/68rg/68RG-main.zip`
- Archive SHA-256: `F518D20B5D9E7BAB3414F6A9AD5B402703A2A5FA705ADAAF37FA69ACC1B53666`

The target already carries the relevant 68RG code. The archive and extracted snapshot are provenance only and are not added to this repository.

Canonical non-68RG research sources:

- Toyobaru-Open-Headunit at `373da28d559b0ccbb90804a8a45db90e5d91f050`
- GR86/Toyobaru-findings-sync at `91b10f230346693cc47b998fb811220e22232214`

Toyobaru-Infotainment-Turbo is an older near-duplicate. Toyobaru-vm-display has uncommitted work. Neither source is copied wholesale.

## Exclusions

The following material must remain outside this public repository:

- `gr86-headunit-firmware`, which is marked private
- CP1CCU_DREC raw captures
- Source `.agents` workspaces
- Firmware and dump images
- Headunit `local-data`
- `build-ssh-package-v3`
- Private lab identities
- Keys and credentials
- VINs and serial numbers
- Generated output
