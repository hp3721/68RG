#!/usr/bin/env bash
# Stage the Linux QEMU runtime. Docker receives no project build context.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
tag=gr86-vmvga-emmc-probe:local
host=tmp/gr86-emmc-batch/pc-vtd-spi/qemu-system-x86_64-vmvga-uart5aee-5ac0-5abc-tx-readback-emmc-batch-classified-handshake-irq-madt-pc-vtd-spi
libs=tmp/qemu-vmvga-emmc-runtime
deps=tmp/vmvga-runtime-20261217
archive=dxvk-native-2.7.1-steamrt-sniper.tar.gz
pin=bf0ebbc4bcdee52811b084abbedba51ccaaa304810ec633b76554e91957d2e20
test -x "$host" && test -f "$libs/libcapstone.so.4" || { echo 'Run build-host.sh first' >&2; exit 1; }
mkdir -p "$deps"
if [[ ! -e "$deps/$archive" ]]; then
    curl -q -fLsS --proto '=https' --proto-redir '=https' --retry 3 \
        "https://github.com/doitsujin/dxvk/releases/download/v2.7.1/$archive" \
        -o "$deps/$archive.part"
    printf '%s  %s\n' "$pin" "$deps/$archive.part" | sha256sum -c -
    mv -n "$deps/$archive.part" "$deps/$archive"
fi
printf '%s  %s\n' "$pin" "$deps/$archive" | sha256sum -c -
mkdir -p "$deps/dxvk"
tar -xzf "$deps/$archive" --no-same-owner -C "$deps/dxvk" usr/lib
test -r "$deps/dxvk/usr/lib/libdxvk_d3d9.so"
if ! docker image inspect "$tag" >/dev/null 2>&1; then
    docker build --tag "$tag" - < qemu/runtime.Dockerfile
else
    echo "Using existing local image $tag"
fi
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
   --env LD_LIBRARY_PATH=/opt/gr86lib:/opt/dxvk \
   -v "$root/$host:/opt/qemu:ro" -v "$root/$libs:/opt/gr86lib:ro" \
   -v "$root/$deps/dxvk/usr/lib:/opt/dxvk:ro" "$tag" \
   sh -ec 'out=$(ldd /opt/qemu); if echo "$out" | grep -F "not found"; then exit 1; fi
           test -r /opt/dxvk/libdxvk_d3d9.so
           python3 -c "import asyncio, pathlib, struct, socket, hashlib, json, threading, tempfile"'
echo 'QNX host loader and DXVK dependencies verified'
