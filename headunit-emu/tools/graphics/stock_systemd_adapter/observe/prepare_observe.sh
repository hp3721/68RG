#!/bin/sh
# Create a new disposable stock-systemd graphics image with observers only.
set -eu
if [ "$#" -ne 1 ]; then
    echo 'usage: prepare_observe.sh tmp/systemd-diag.XXXXXXXX/root-diagnostic.img' >&2
    exit 2
fi
root_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
cd "$root_dir"
source_image=$(realpath "$1")
case "$source_image" in
    "$root_dir"/tmp/systemd-diag.*/root-diagnostic.img) ;;
    *) echo 'refusing non-disposable source image' >&2; exit 2;;
esac
source_dir=$(dirname "$source_image")
test -f "$source_image" && test ! -L "$source_image"
test -f "$source_dir/graphics-adapter-ready.txt"
grep -qx 'A14_STOCK_SYSTEMD_GRAPHICS_ADAPTER=1' \
    "$source_dir/graphics-adapter-ready.txt"
test -f "$source_dir/graphics-stage-sha256.txt"
test "$(stat -c %s "$source_image")" -eq 3670016000

out=$(mktemp -d "$root_dir/tmp/systemd-diag.XXXXXXXX")
image="$out/root-diagnostic.img"
qemu-img convert -q -f raw -O raw -S 4096 "$source_image" "$image"
test "$(stat -c %s "$image")" -eq 3670016000
cp "$source_dir/graphics-adapter-ready.txt" \
   "$source_dir/graphics-stage-sha256.txt" \
   "$source_dir/stock-root-sha256.txt" "$out/"

script_dir="$root_dir/tools/graphics/stock_systemd_adapter/observe"
log="$out/observe-debugfs.log"
write_file() {
    from=$1
    to=$2
    debugfs -w -R "write $from $to" "$image" >> "$log" 2>&1
    debugfs -w -R "set_inode_field $to mode 0100644" "$image" >> "$log" 2>&1
    debugfs -R "stat $to" "$image" 2>/dev/null | grep -q 'Mode:  0644'
}
for name in gr86-dlt-observe.service gr86-state.service gr86-state.timer; do
    write_file "$script_dir/$name" "/etc/systemd/system/$name"
done
write_file "$script_dir/gr86-state-snapshot.sh" \
    /opt/gr86-emulator/gr86-state-snapshot.sh
write_file "$script_dir/gr86-dlt-observe-run.sh" \
    /opt/gr86-emulator/gr86-dlt-observe-run.sh
debugfs -w -R 'mkdir /etc/systemd/system/dlt.service.wants' \
    "$image" >> "$log" 2>&1
debugfs -R 'stat /etc/systemd/system/dlt.service.wants' "$image" 2>/dev/null \
    | grep -q '^Inode:'
debugfs -w -R 'symlink /etc/systemd/system/dlt.service.wants/gr86-dlt-observe.service ../gr86-dlt-observe.service' \
    "$image" >> "$log" 2>&1
debugfs -w -R 'symlink /etc/systemd/system/multi-user.target.wants/gr86-state.timer ../gr86-state.timer' \
    "$image" >> "$log" 2>&1
for path in \
    /etc/systemd/system/dlt.service.wants/gr86-dlt-observe.service \
    /etc/systemd/system/multi-user.target.wants/gr86-state.timer; do
    debugfs -R "stat $path" "$image" 2>/dev/null | grep -q 'Type: symlink'
done
printf '%s\n' \
    'A14_STOCK_SYSTEMD_OBSERVERS=1' \
    'ROOT_IMAGE=root-diagnostic.img' \
    'DLT_FILES=/log/gr86-observe.<pid>.dlt' \
    'STATE_FILES=/log/gr86-state-*.txt' \
    'FRAME_FILES=/log/gr86-frame-*.ppm' \
    > "$out/observer-ready.txt"
printf 'GR86_SYSTEMD_OBSERVER_READY=%s\n' "$image"
