#!/usr/bin/env bash
# Rebuild only the emulated front panel in a new private helper, leaving
# every other board adapter, launch profile, and input image untouched.
set -euo pipefail
cd "$(dirname "$0")/../.."
src="$PWD/tools/graphics/stock_boot_adapter"
base=$1
digest=$2
[[ $base =~ ^tmp/stock-boot-trace\.[A-Za-z0-9]{8}/helper\.img$ ]]
[[ $digest =~ ^[a-f0-9]{64}$ ]]
test -f "$base" && test ! -L "$base" && test ! -L "$(dirname "$base")"
printf '%s  %s\n' "$digest" "$base" | sha256sum -c --status -
work=$(mktemp -d "$PWD/tmp/stock-boot-trace.XXXXXXXX")
echo "TRACE_WORK=tmp/$(basename "$work")"
export TMPDIR="$work"
lib=libgr86-cid-panel.so
docker run --rm --pull never --network none --read-only --tmpfs /tmp:rw,exec \
    --cap-drop ALL --security-opt no-new-privileges \
    -v "$src:/src:ro" -v "$work:/out:rw" cerroy/qnx700:1.0 bash -ec '
        source /opt/qnx700/qnxsdp-env.sh >/dev/null
        cd /tmp
        export TMPDIR=/tmp
        cp /src/cid_panel.c .
        qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O2 -shared -fPIC -o /out/libgr86-cid-panel.so cid_panel.c'
test -s "$work/$lib"
cp --sparse=always "$base" "$work/helper.img"
cd "$work"
printf '%s  helper.img\n' "$digest" | sha256sum -c --status -
mkdir media
cleanup() {
    if mountpoint -q media; then umount media; fi
    rmdir media
}
trap cleanup EXIT
inventory() {
    ( cd media
      find . -type f ! -path "./adapter/$lib" -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum )
}
mount -t vfat -o loop,rw,nodev,nosuid,noexec helper.img media
cmp "$src/ButtonPublisherForFHI" media/adapter/ButtonPublisherForFHI
test -s "media/adapter/$lib"
inventory > before.sha256
sha256sum "media/adapter/$lib" > previous-module.sha256
cp "$lib" "media/adapter/$lib"
umount media
fsck.fat -n helper.img
mount -t vfat -o loop,ro,nodev,nosuid,noexec helper.img media
cmp "$lib" "media/adapter/$lib"
inventory > after.sha256
cmp before.sha256 after.sha256
umount media
sha256sum helper.img "$lib" | tee panel.sha256
