# Toyobaru Wide Open

Toyobaru Wide Open is an owner-focused research and development project working toward end-user-friendly modification of Toyota GR86 and Subaru BRZ Denso head units. The project documents what is known, identifies what still needs validation, and keeps the work grounded in evidence rather than promising consumer-ready features that have not been demonstrated.

## Project status

This repository is technical research and component work, not an end-user modification package. It does not currently provide a supported installer, a complete recovery process, or a validated path to consumer-ready wireless projection, cluster customization, telemetry, or other modifications. Head-unit software and hardware vary by market, release, and vehicle. Any future end-user workflow must be reproducible, reversible where possible, and validated on the intended platform before it is presented as supported.

## Research and evidence

The [research index](docs/research/README.md) consolidates the project's public findings by platform, vehicle data, interfaces, connectivity, diagnostics, emulation, personalization, and applications.

Research documents label evidence as **[V] Verified**, **[I] Inferred**, **[E] External/unverified**, or **[GAP] Unknown**. When research conflicts about access, update packages, or emulator behavior, the existing **68RG** material in this repository takes precedence. See the [source register](docs/research/sources.md) for pinned source revisions and exclusions.

## Repository contents

- [`docs/research/`](docs/research/README.md) contains the living research summaries, evidence limits, and source provenance.
- [`headunit-emu/`](headunit-emu/README.md) contains technical emulator documentation. Its workflows require target-specific inputs and, for some checks, private lab material that is not part of this repository.
- [`root-ssh/`](root-ssh/firmware-patch-ssh/README.md) contains existing low-level 68RG research components. They are engineering references, not end-user instructions or supported modification procedures.

## Contributing research

Contributions should add sanitized, reproducible evidence with its method and source. Do not commit firmware or dump images, raw captures, credentials, keys, private identities, VINs, serial numbers, generated output, or uncommitted work from other repositories. Record unknowns and limitations alongside positive results.

## Questions and credits

Use GitHub issues for questions or research discussion. This project acknowledges the original 68RG work and the community research sources recorded in the [source register](docs/research/sources.md).

If you find the project helpful, consider [sponsoring rmroller on GitHub](https://github.com/sponsors/hp3721).
