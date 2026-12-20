# Applications

## Application model

[V] The examined HMI loads stock `VIEW_MODE_*` SWF applications through a single AIRPlayer/Director process. The menu and service interfaces are primarily compiled application content rather than a declarative app registry.

[V] The documented toolchain can build compatible SWF output offline. A generated artifact is not included in this repository.

[I] A new HMI view would require integration with the target's firmware application set and target-specific validation rather than a loose-file installation assumption.

[GAP] Application lifecycle, target delivery, and durable installation behavior remain unresolved for this repository.

## Boundaries

[V] This summary does not import external installers, firmware payloads, or app assets that are absent from Toyobaru-Wide-Open. 68RG remains authoritative where its existing material overlaps an access or update claim.

## Sources

- `Toyobaru-findings-sync@91b10f230346693cc47b998fb811220e22232214`: `docs/apps/README.md`.
- 68RG precedence: [source register](sources.md).
