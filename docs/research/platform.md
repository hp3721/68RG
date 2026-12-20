# Platform

## Scope

[V] The documented US A14 platform is a Denso CP1 unit with a type-1 hypervisor that hosts QNX vehicle services and a Linux infotainment guest. QNX owns cluster rendering, display routing, CAN middleware, and vehicle services; Linux hosts the Weston/AIRPlayer HMI, projection, audio, and telematics services.

[V] The guests communicate through the Hydra and service-bus stack over SDIO. The QNX boot path uses SLM, while the Linux guest uses systemd.

## Storage and packages

[V] Official package inspection identified QNX, Linux, and hypervisor component groups. The documented storage layout uses redundant QNX and Linux slots, plus separate application, logging, backup, and secure-data partitions.

[V] The inspected QNX content includes compressed IFS images; the Linux root filesystem is ext4. These observations describe examined releases and do not establish a complete device image or a restore procedure.

[I] Redundant operating-system slots are consistent with an update design that stages an inactive slot before a later transition.

[GAP] A complete physical backup, recovery method, and restore validation remain unverified.

## Update boundary

[V] Existing 68RG material in this repository is authoritative for overlapping access, update-package, and emulator claims. This page deliberately does not restate competing procedures.

[V] Official-media research supports inspecting package structure and observing virtual media. It does not establish that a modified package is accepted or recoverable on a physical unit.

## Sources

- `Toyobaru-Open-Headunit@373da28d559b0ccbb90804a8a45db90e5d91f050`: `research/platform/architecture/README.md`, `filesystems/README.md`, and `updates/README.md`.
- `Toyobaru-findings-sync@91b10f230346693cc47b998fb811220e22232214`: `docs/architecture/README.md`, `catalog/README.md`, and `updater/README.md`.
- 68RG precedence: [source register](sources.md).
