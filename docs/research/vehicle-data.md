# Vehicle data

## CAN delivery

[V] Firmware and trace analysis identified 21 registered receive IDs and three transmit IDs in the head-unit CAN middleware. Registration records describe subscriptions, not proof that an ID carried traffic on a particular vehicle.

[V] The middleware delivers a full eight-byte payload when its notification conditions are met. Its 64-bit masks are change-notification triggers rather than field selectors; zero denotes whole-frame delivery.

[V] Engine RPM was observed on CAN ID `0x040`, bytes 2–3, little-endian with mask `0x3fff`, in collaborator multi-bus logging. The documented periodic refresh estimate remains a calculation until measured on a live unit.

[V] `VehicleInformation::Rev` represents reverse state, not engine RPM. `ShiftPos` is a separately identified vehicle-information property consumed by projection services.

## Meanings and gaps

[E] Community decoder tables propose meanings for many registered IDs, including steering, speed, temperatures, odometer, and ignition signals. They are candidates for confirmation on the target vehicle, not verified target mappings.

[I] The observed CAN-to-service architecture makes the registered data available to downstream head-unit services, subject to the unresolved AppID-to-service mapping.

[GAP] The mapping from every subscriber identifier to a service, remaining signal semantics, manual-transmission gear behavior, and live update rates need controlled vehicle or bench evidence.

## Provenance

[V] Vehicle configuration and region fields are documented as car-provided data brokered by the STC path. The inference that a firmware flash preserves those values depends on unverified persistence of the relevant vehicle-side data.

## Sources

- `Toyobaru-Open-Headunit@373da28d559b0ccbb90804a8a45db90e5d91f050`: `research/vehicle-data/can/README.md`.
- `Toyobaru-findings-sync@91b10f230346693cc47b998fb811220e22232214`: `docs/can/README.md`.
