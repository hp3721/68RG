# Build both QEMU hosts

Both hosts use QEMU 11.1.1. Use a separate source export for each patch. The exporter checks file hashes before and after applying each patch. [Pinned QEMU revision](https://github.com/qemu/qemu/tree/c3d48b7d1e89604920e5b81b91140c2ad39a1943)

| Build | Source base | Patch and hashes |
| --- | --- | --- |
| Linux host for QNX | QEMU plus the pinned [VMVGA hardware tree](https://github.com/qemus/qemu-vmvga/tree/d5bb723f0f152440daf4e9dbc8c7568f6d40be4c) | [Patch](qnx-host.patch) · [Hashes](qnx-host.json) |
| Windows WHPX host for Linux | QEMU | [Patch](windows-hydra.patch) · [Hashes](windows-hydra.json) |

## QNX host in Ubuntu WSL

Install the tools in the main guide, then run these commands from the extraction root.

```bash
sudo apt-get install -y gcc g++ make cmake ninja-build pkg-config python3-pip \
    python3-venv libglib2.0-dev libpixman-1-dev libcapstone-dev libpng-dev \
    libudev-dev libzstd-dev zlib1g-dev liblzo2-2
mkdir -p tmp
export TMPDIR="$PWD/tmp" PYTHONDONTWRITEBYTECODE=1
python3 -m pip install --no-cache-dir --target "$PWD/tmp/qemu-py" \
    'setuptools==81.0.0' 'wheel==0.46.3' 'tomli==2.4.0' 'packaging==26.0'
export PYTHONPATH="$PWD/tmp/qemu-py"
python3 -B qemu/sources.py qnx-host
JOBS=6 bash qemu/build-host.sh
bash qemu/runtime.sh
```

Save the printed QEMU hash. The runtime stages DXVK 2.7.1 and checks that the container can load QEMU and its libraries.

## Windows WHPX host

Run `python3 -B qemu/sources.py windows-hydra` in WSL. Then build and stage the Windows runtime in MSYS2 MINGW64. Save its executable hash and register both hashes with `pin_runtime.py`. [Windows build guide](../tools/graphics/portable/WINDOWS.md) · [Pinning command](../README.md#build-and-run)

After a compiler interruption, rerun the build script. A completed source export has `source.ready` beside `qemu-lf/`. Use a fresh extraction after an incomplete export. `qemu/sources.py --help` lists the local mirror options.

Review upstream licenses before redistribution. [QEMU COPYING](https://github.com/qemu/qemu/blob/c3d48b7d1e89604920e5b81b91140c2ad39a1943/COPYING)
