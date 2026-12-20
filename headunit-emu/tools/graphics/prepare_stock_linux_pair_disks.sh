#!/bin/sh
# Prepare disposable stock-Linux block devices for the Docker QNX/Linux pair.
# This script does not start either guest or modify the diagnostic root.
set -eu

root_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root_dir"
if { [ "$#" -ne 2 ] && [ "$#" -ne 3 ] && [ "$#" -ne 5 ]; } || [ "$1" != --diagnostic-root ]; then
    echo 'Expected --diagnostic-root tmp/systemd-diag.<id>/root-diagnostic.img [--air-transmitter [--air-base PATH]]' >&2
    exit 2
fi
air_transmitter=0
if [ "$#" -ge 3 ]; then
    [ "$3" = --air-transmitter ] || exit 2
    air_transmitter=1
fi
air_base=
if [ "$#" -eq 5 ]; then
    test "$4" = --air-base
    printf '%s\n' "$5" | grep -Eq '^tmp/stock-linux-pair\.[A-Za-z0-9]{8}/root-air-transmitter\.img$' || exit 2
    air_base="$root_dir/$5"
    test "$(realpath "$air_base")" = "$air_base"
    test -f "$air_base"
fi
diagnostic_root=$2
case "$diagnostic_root" in
    "$root_dir"/tmp/systemd-diag.*) diagnostic_root=${diagnostic_root#"$root_dir"/} ;;
esac
printf '%s\n' "$diagnostic_root" | grep -Eq '^tmp/systemd-diag\.[A-Za-z0-9]{8}/root-diagnostic\.img$' || exit 2
test -f "$diagnostic_root" && test ! -L "$diagnostic_root"
test "$(stat -c %s "$diagnostic_root")" -eq 3670016000
diagnostic_dir=${diagnostic_root%/root-diagnostic.img}
test -s "$diagnostic_dir/graphics-adapter-ready.txt"
test "$(head -n 1 "$diagnostic_dir/graphics-adapter-ready.txt")" = A14_STOCK_SYSTEMD_GRAPHICS_ADAPTER=1
sha256sum -c --status "$diagnostic_dir/graphics-stage-sha256.txt"
command -v qemu-img >/dev/null
command -v mkfs.ext4 >/dev/null

out=$(mktemp -d "$root_dir/tmp/stock-linux-pair.XXXXXXXX")
backing=$(realpath "$diagnostic_root")
if [ "$air_transmitter" -eq 1 ]; then
    stock_config="$diagnostic_dir/graphics-stage/stock-weston.ini"
    test -f "$stock_config" && test ! -L "$stock_config"
    printf '%s  %s\n' \
        22286a630430658a9e5cb6ad60d72625041ee563f58e4c77b1a3fd5a7726e4e2 \
        "$stock_config" | sha256sum -c --status -
    python3 tools/graphics/stock_systemd_adapter/make_weston_config.py \
        --keep-transmitter "$stock_config" "$out/weston-air-transmitter.ini"
    # Only this copied diagnostic root is mutated. The stock and prepared roots
    # remain read-only inputs; the final guest disk is still a disposable COW.
    config_path=/etc/xdg/weston/weston-gr86-emulator.ini
    if [ -n "$air_base" ]; then
        # The launcher verifies the supplied SHA256 and binds this input read-only.
        # Never reuse a prior writable overlay, data disk or persistent state.
        backing="$air_base"
        cmp -s "${air_base%/*}/weston-before.ini" "$diagnostic_dir/graphics-stage/weston-gr86-emulator.ini"
        cmp -s "${air_base%/*}/weston-after.ini" "$out/weston-air-transmitter.ini"
    else
        backing="$out/root-air-transmitter.img"
        cp --reflink=auto --sparse=always "$diagnostic_root" "$backing"
        debugfs -R "dump $config_path $out/weston-before.ini" "$backing" > "$out/weston-debugfs.log" 2>&1
        cmp -s "$out/weston-before.ini" "$diagnostic_dir/graphics-stage/weston-gr86-emulator.ini"
        debugfs -w -R "rm $config_path" "$backing" >> "$out/weston-debugfs.log" 2>&1
        debugfs -w -R "write $out/weston-air-transmitter.ini $config_path" "$backing" >> "$out/weston-debugfs.log" 2>&1
        debugfs -w -R "set_inode_field $config_path mode 0100644" "$backing" >> "$out/weston-debugfs.log" 2>&1
    fi
    test "$(stat -c %s "$backing")" -eq 3670016000
    debugfs -R "stat $config_path" "$backing" 2>/dev/null | grep -q 'Mode:  0644'
    debugfs -R "dump $config_path $out/weston-after.ini" "$backing" >> "$out/weston-debugfs.log" 2>&1
    cmp -s "$out/weston-after.ini" "$out/weston-air-transmitter.ini"
    sha256sum "$out/weston-air-transmitter.ini" "$out/weston-after.ini" > "$out/weston-air-sha256.txt"
    printf '%s\n' \
        'A14 disposable Linux root: preserve stock transmitter.so and 172.16.21.2:65005 remote output.' \
        'QEMU-only Weston substitution: DRM backend -> Wayland backend; remove physical HDMI output sections.' \
        'Stock image and original prepared diagnostic root remain unchanged.' \
        > "$out/air-transmitter-deviations.txt"
fi
qemu-img create -q -f qcow2 -F raw -b "$backing" "$out/root.qcow2"
for entry in 'vdb:other-root' 'vdc:gracenote' 'vdd:data' 'vde:pdm' \
             'vdf:log' 'vdg:secure' 'vdh:ramdisk'; do
    node=${entry%%:*}
    label=${entry#*:}
    # /data was full before the stock TCF oneshot on 64 MiB. Give this
    # disposable volume headroom, independently of the real eMMC geometry.
    # Keep the log/recovery disk and all other fixture sizes unchanged.
    case "$node" in
        vdd) size=512M ;;
        *) size=64M ;;
    esac
    truncate -s "$size" "$out/$node.img"
    mkfs.ext4 -F -q -L "gr86-$label" "$out/$node.img"
done
qemu-img info --backing-chain "$out/root.qcow2" > "$out/root-backing.txt"
printf '%s\n' \
    'vda=root.qcow2 (disposable COW over diagnostic A14 root)' \
    'vdb=other-root.img' 'vdc=gracenote.img' 'vdd=data.img' \
    'vde=pdm.img' 'vdf=log.img' 'vdg=secure.img' 'vdh=ramdisk.img' \
    > "$out/block-map.txt"
printf 'GR86_LINUX_PAIR_DISKS=%s\n' "$out"
