# Diagnostics

## Captures and DLT

[V] DLT routing in the inspected root filesystem separates application contexts into named log files. The documented iPod records use standard DLT storage framing with binary payloads.

[V] A physical diagnostic export recorded HMI geometry, service shutdown activity, and retained crash metadata. These records support observations about the captured unit and time window only.

[I] Correlating DLT context, emitting process, software build, and timestamp is necessary before treating a log line as a subsystem conclusion.

[GAP] The initiating cause of the documented restart and the triggers for retained projection-service failures were not established by the reviewed captures.

## Handling limits

[V] Raw captures, core dumps, device identifiers, and local artifacts remain outside this repository. This document retains only summarized evidence and source locations.

## Sources

- `Toyobaru-Open-Headunit@373da28d559b0ccbb90804a8a45db90e5d91f050`: `research/diagnostics/README.md` and its referenced DLT tooling summaries.
