# Personalization

## Findings

[V] The stock radio HMI uses named atlas assets for home-screen visuals. Documented offline round trips preserve the examined atlas layout, while runtime loading of edited artwork is unverified.

[V] MIDDraw contains an embedded texture bank and renders cluster state received through the MeterCore path. The documented navigation-image channel is a specific exception to otherwise embedded cluster resources.

[I] Existing display structures may support constrained customization, while renderer modification offers broader control with greater validation burden.

[GAP] Runtime acceptance, visual fidelity on target hardware, and a safe route for new cluster content remain unresolved.

## Boundaries

[V] This repository contains conclusions and no firmware assets, texture banks, or external tooling absent from the target.

## Sources

- `Toyobaru-findings-sync@91b10f230346693cc47b998fb811220e22232214`: `docs/personalization/README.md`.
