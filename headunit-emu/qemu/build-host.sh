#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
test -f tmp/qemu-vmvga-emmc-src/source.ready
build=$root/tmp/qemu-vmvga-emmc-build
runtime=$root/tmp/qemu-vmvga-emmc-runtime
bin=$root/tmp/gr86-emmc-batch/pc-vtd-spi
name=qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx-readback-emmc-batch-classified-handshake-irq-madt-pc-vtd-spi
mkdir -p "$build" "$runtime" "$bin"
export TMPDIR="$build" PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
export PATH="$HOME/.local/bin:$PATH"
cd "$build"
if [[ ! -e build.ninja ]]; then
    ../qemu-vmvga-emmc-src/qemu-lf/configure \
        --target-list=x86_64-softmmu --disable-docs --disable-tools --disable-guest-agent \
        --disable-gtk --disable-sdl --disable-rust --disable-werror --disable-debug-info \
        --disable-download --enable-fdt=internal --disable-slirp
fi
ninja -j "${JOBS:-4}" qemu-system-x86_64
install -m 755 qemu-system-x86_64 "$bin/$name"
if ldd "$bin/$name" | grep -q 'libcapstone.so.4'; then
    cp -L "$(ldd "$bin/$name" | awk '/libcapstone.so.4/ {print $3}')" "$runtime/libcapstone.so.4"
else
    echo 'The launcher expects the Ubuntu 22.04 Capstone 4 library.' >&2
    exit 1
fi
cd "$root"
sha256sum "tmp/gr86-emmc-batch/pc-vtd-spi/$name"
