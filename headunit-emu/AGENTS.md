LLM Generated...

# GR86 emulator working instructions

Read [README.md](README.md) first. Start by verifying the extraction. Preserve this source ZIP as a clean reference. Treat all local material in `tmp/`, `US/` and `tools/qemu-win/runtime/` as private. Keep all generated files inside this workspace. Never move unrelated projects, previous machine state, firmware, pairing records, phone data, credentials, or raw captured data into a new handoff.

Keep the `LLM Generated...` label at the top of the project documents when editing or exporting them.

## Scope

Use TG1CMM A14. The main test is a stock QNX service boot, the Linux AIR Home UI and then the virtual projection link. Prefer original components and their readiness signals. Confine hardware substitutions to QEMU and the disposable board, display and network adapters. Preserve the service order. Reproduce one failure with observations before changing the board. Keep the visible output at 800 × 480 and use native QEMU input. The Windows switch panel is separate.

Only one operator owns the emulator at a time. Announce ownership before starting a pair and release it after verifying shutdown. Look for the workspace reservation, existing QEMU processes and Docker containers on this machine before launching from another extraction. Never clear another operator's reservation or kill unrelated instances. Other agents can review source and completed, sanitized reports. No real phone, radio, car, signing material or firmware write is required for Home and virtual pairing.

## Useful entry points

- [QEMU](qemu/README.md) pins the two host builds. [Images](images/README.md) builds their private inputs from the owner's release. [Virtual tests](VIRTUAL.md) describes the simulated peer, receiver and profile chain.
- [Windows launcher](tools/graphics/start_a14_home.ps1) checks the selected profile and acquires the slot. [Supervisor](tools/graphics/probe_qnx_vmvga_emmc_dualpair.py) starts the isolated QNX and Linux pair. [WHPX](tools/graphics/run_pair_whpx.py) owns Linux VGA, input and temporary overlays.
Report the last verified stage and exact first blocker. Keep raw logs and screenshots private. Use synthetic peers for the standard tests. The optional wireless CarPlay profile uses the separate, authorized emulator lab setup in [CARPLAY.md](CARPLAY.md).
