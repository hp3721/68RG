#!/bin/bash
# Only change the emulator's compositor and service overrides in a new copy.
# Keep the original A14 app binaries, transmitter, IVI policy and ILM untouched.
set -euo pipefail
cd "$(dirname "$0")/../../.."
src=tools/graphics/stock_systemd_adapter
base=${1:?supply a staged A14 air-transmitter image}
digest=${2:?supply its verified SHA256}
[[ "$base" =~ ^tmp/stock-linux-pair\.[a-zA-Z0-9]{8}/root-air-transmitter\.img$ ]]
[[ "$digest" =~ ^[a-fA-F0-9]{64}$ && "$(realpath "$base")" == "$PWD/$base" ]]
printf '%s  %s\n' "$digest" "$base" | sha256sum -c --status -
out=$(mktemp -d "$PWD/tmp/stock-linux-pair.XXXXXXXX")
echo "DUAL_WORK=$out"
image="$out/root-air-transmitter.img"
log="$out/staging.log"
sh "$src/build_compositor.sh" "$out"
cp "${base%/*}/weston-before.ini" "${base%/*}/weston-after.ini" "$out/"
cp --reflink=auto --sparse=always "$base" "$image"
printf '%s  %s\n' "$digest" "$image" | sha256sum -c --status -
debugfs -R "dump /etc/xdg/weston/weston-gr86-emulator.ini $out/original.ini" "$image" >> "$log" 2>&1
cmp "$out/weston-after.ini" "$out/original.ini"
replace_adapter() {
    local old=$1 guest=$2 next=$3 mode=$4
    debugfs -R "dump $guest $next.before" "$image" >> "$log" 2>&1
    cmp "$old" "$next.before"
    debugfs -w -R "rm $guest" "$image" >> "$log" 2>&1
    debugfs -w -R "write $next $guest" "$image" >> "$log" 2>&1
    debugfs -w -R "set_inode_field $guest mode 010$mode" "$image" >> "$log" 2>&1
    debugfs -R "stat $guest" "$image" 2>/dev/null | grep -q "Mode:  $mode"
    debugfs -R "dump $guest $next.after" "$image" >> "$log" 2>&1
    cmp "$next" "$next.after"
}
sed '/^Environment=GR86_QEMU_VGA=1$/a Environment=GR86_QEMU_DUAL_OUTPUT=1' \
    "$src/gr86-virtual-display.service" > "$out/dual-display.service"
grep -qx 'Environment=GR86_QEMU_DUAL_OUTPUT=1' "$out/dual-display.service"
sed 's/--backend=wayland-backend.so /--backend=wayland-backend.so --sprawl /' \
    "$src/weston-dropin.conf" > "$out/dual-weston.conf"
grep -q -- '--sprawl ' "$out/dual-weston.conf"
replace_adapter "$src/gr86-virtual-display.service" /etc/systemd/system/gr86-virtual-display.service \
    "$out/dual-display.service" 0644
replace_adapter "$src/weston-dropin.conf" /etc/systemd/system/weston.service.d/10-gr86-virtual-display.conf \
    "$out/dual-weston.conf" 0644
debugfs -R "dump /opt/gr86-emulator/gr86-compositor $out/previous-compositor" "$image" >> "$log" 2>&1
cmp "$out/gr86-compositor" "$out/previous-compositor"
replace_adapter "$out/previous-compositor" /opt/gr86-emulator/gr86-compositor \
    "$out/gr86-compositor" 0755
e2fsck -fn "$image" >> "$log" 2>&1
sha256sum "$out"/{dual-display.service,dual-weston.conf,gr86-compositor,weston-after.ini} > "$out/adapter.sha256"
echo "DUAL_BASE=${image#"$PWD/"}"
sha256sum "$image"
