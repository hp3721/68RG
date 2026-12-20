#!/bin/bash
# Local-only extension of the verified A14 emulator snapshot. Leave the
# projection profile, systemd graph, radio stack and base image unchanged.
set -euo pipefail
cd "$(dirname "$0")/../../.."
test "$#" -eq 0
export LC_ALL=C
src=tools/graphics/stock_systemd_adapter
home=tmp/a14-home
pin=$home/tel-profile.json
test "$(realpath tmp)" == "$(pwd -P)/tmp"
test "$(realpath "$home")" == "$(pwd -P)/$home"
test ! -e tmp/qemu_slot.lock && test ! -L tmp/qemu_slot.lock || exit 2
test ! -L "$home/projection.json"
base_hash=$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8-sig"))["linux"]["sha256"].lower())' "$home/projection.json")
[[ "$base_hash" =~ ^[a-f0-9]{64}$ ]]
base=$(python3 -B - "$home/projection.json" "$base_hash" <<'PY'
import json, re, sys
with open(sys.argv[1], encoding="utf-8-sig") as f:
    profile=json.load(f)
image=profile["linux"]
if (profile["board"] != "TG1CMM-A14-FHI-VMware" or image["sha256"].lower() != sys.argv[2]
    or not re.fullmatch(r"tmp/stock-linux-pair\.[a-zA-Z0-9]{8}/root-air-transmitter\.img",image["file"])):
    raise SystemExit("No matching staged emulator base")
print(image["file"])
PY
)
test "$(realpath -e "$base")" == "$(pwd -P)/$base"
test "$(stat -c %s "$base")" = 3670016000
out=$(mktemp -d tmp/stock-linux-pair.XXXXXXXX)
export TMPDIR="$PWD/$out"
image=$out/root-air-transmitter.img
log=$out/telephone-stage.log
sh "$src/build_process_load.sh" "$out" tel-profile >> "$log"
for sidecar in weston-before.ini weston-after.ini; do
    file=$(dirname "$base")/$sidecar
    test -f "$file" && test ! -L "$file" || exit 2
    cp -- "$file" "$out/$sidecar"
    cmp "$file" "$out/$sidecar"
done
cp --sparse=always --reflink=auto -- "$base" "$image"
test "$(stat -c %h "$image")" = 1
test ! "$image" -ef "$base"
echo "$base_hash  $image" | sha256sum -c --status -
debugfs -R "dump /etc/xdg/weston/weston-gr86-emulator.ini $out/check.ini" "$image" >> "$log" 2>&1
cmp "$out/check.ini" "$out/weston-after.ini"
snapshot=/opt/gr86-emulator/gr86-state-snapshot.sh
debugfs -R "dump $snapshot $out/before" "$image" >> "$log" 2>&1
# The portable scene already includes the media observer.
cmp "$out/before" "$(dirname "$base")/snapshot-after"
serial=$src/observe/serial-summary.sh
tail -c "$(stat -c %s "$serial")" "$out/before" | cmp - "$serial"
cp "$out/before" "$out/after"
printf '\n/opt/gr86-emulator/gr86-tel-profile >/dev/ttyS0 2>/dev/null || :\n' >> "$out/after"
sh -n "$out/after"
put_new() {
    local file=$1 target=$2 mode=$3
    if debugfs -R "stat $target" "$image" 2>/dev/null | grep -q '^Inode:'; then exit 2; fi
    debugfs -w -R "write $out/$file $target" "$image" >> "$log" 2>&1
    debugfs -w -R "set_inode_field $target mode 010$mode" "$image" >> "$log" 2>&1
    debugfs -R "stat $target" "$image" 2>/dev/null | grep "Mode:  $mode" >> "$log"
    debugfs -R "dump $target $out/$file.check" "$image" >> "$log" 2>&1
    cmp "$out/$file" "$out/$file.check"
}
put_new gr86-tel-profile /opt/gr86-emulator/gr86-tel-profile 0755
debugfs -w -R "rm $snapshot" "$image" >> "$log" 2>&1
put_new after "$snapshot" 0644
hash=$(sha256sum "$image" | cut -d' ' -f1)
test ! -e tmp/qemu_slot.lock && test ! -L tmp/qemu_slot.lock || exit 2
printf '{"base_sha256":"%s","linux":{"file":"%s","sha256":"%s"}}\n' \
    "$base_hash" "$image" "$hash" > "$out/tel-profile.json"
mv -T -- "$out/tel-profile.json" "$pin"
printf 'A14 telephone observer staged %s %s\n' "$out" "$hash"
