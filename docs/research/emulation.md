# Emulation

## Evidence level

[V] The target emulator documentation describes a paired QNX and Linux A14 environment with an 800 × 480 touch view and a separate control panel. Its published behavior is authoritative over conflicting emulator claims in imported research.

[V] The Linux HMI bench reached factory HMI screens and exercised selected input, media, settings, and persistent-disk behaviors. Those results depend on simulated vehicle status, radios, storage, and guest peripherals.

[V] The paired A14 bench reached a factory Home screen and recorded meter-rendering states. Its virtual update media was read by stock components, but update eligibility and installation were not confirmed.

[I] Emulator results are useful for controlled software-path evidence but cannot establish physical RF, vehicle-bus, camera, speaker, cluster, or phone behavior.

[GAP] Live CarPlay requires separately provisioned private inputs and an authorized lab setup. Those identities, keys, phone-derived data, and generated output are not repository material.

## Authoritative runbooks

[V] See the existing [emulator README](../../headunit-emu/README.md), [virtual-fixture guide](../../headunit-emu/VIRTUAL.md), and [CarPlay guide](../../headunit-emu/CARPLAY.md) for the target's current runbooks.

## Sources

- Target 68RG documentation: `headunit-emu/README.md`, `VIRTUAL.md`, and `CARPLAY.md`.
- `Toyobaru-Open-Headunit@373da28d559b0ccbb90804a8a45db90e5d91f050`: `research/emulator-results/linux-hmi/README.md` and `paired-a14/README.md`.
