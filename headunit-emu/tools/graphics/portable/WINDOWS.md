# WHPX host build

This step builds one x86-64 Windows executable for the base panel and optional isolated SDIO controller. Additional virtual hardware is enabled only by the matching launcher options. Use [qemu/README.md](../../../qemu/README.md) for the separate Linux VMVGA host.

1. In Ubuntu WSL, change to the extraction root and run the following command once. Skip it if the QEMU guide has already created the verified export in `tmp/qemu-hydra-src/qemu-lf`.

```bash
python3 -B qemu/sources.py windows-hydra
```

2. Install MSYS2 on the Windows host. Open a **MINGW64** shell, update it and restart that shell if Pacman asks. Use the native MinGW64 packages for the build toolchain.

```bash
pacman -Syu
pacman -S --needed git tar make diffutils zstd \
    mingw-w64-x86_64-gcc mingw-w64-x86_64-binutils \
    mingw-w64-x86_64-ninja mingw-w64-x86_64-pkgconf \
    mingw-w64-x86_64-python
```

The validated MINGW64 build used GCC 15.2.0, binutils 2.45, Ninja 1.13.1, pkgconf 2.5.1 and MinGW Python 3.12.11.

3. Return to the extraction root in that shell. Change the sample path if needed. The script expects a fresh output location and an idle emulator.

```bash
cd /c/GR86
JOBS=4 bash tools/graphics/portable/build_windows.sh
```

`windows_build.py` verifies the patched files against `qemu/windows-hydra.json`. The dependency list `windows-deps.sha256` records SHA-256, byte count and filename for each of 38 MSYS2 packages and six Python wheels. The Python helper downloads the missing archives into `tmp/windows-build-cache` and verifies them before use. QEMU's own matching wheels are accepted from the source export. Dependencies are unpacked into a private build prefix. No current board archive, existing donor build or previous VM output is needed.

For offline reconstruction, populate the same cache with the exact files named by the list and use `bash tools/graphics/portable/build_windows.sh --offline` after preparing the source export. The toolchain and patched source must already be available. Do not apply a second SDIO overlay to the patched export.

4. Keep the printed `Windows SHA256` for `pin_runtime.py`. The packaging helper reads the linked executable with `objdump.exe`, collects its transitive DLLs and boot files, compiles the GTK schemas, and compares the complete staged inventories. The script creates `tools/qemu-win/runtime` plus `tmp/a14-home/hydra.json` and `tmp/a14-home/hydra-north.json`. The latter two reference the same optional-device build. Do not copy either runtime or any of its local metadata into the source handoff.

5. In PowerShell from the extraction root, verify both optional device profiles. Neither command starts QEMU.

```powershell
py -3.12 -B tools/graphics/sdio_lab/whpx_runtime.py
py -3.12 -B tools/graphics/sdio_lab/whpx_runtime.py --north
```

Compare the two printed hashes with the reviewed build result. Continue with [the main guide](../../../README.md) to pin both host binaries and build the guest inputs. A different MinGW toolchain or local build directory can change the executable digest even when source pins match. Do not reuse another PC's local runtime record.
