#!/bin/sh
# Add read-only Linux service/DLT observers to a new disposable A14 root.
# Preserve the graphics-stage reference files so the stock AIR transmitter
# paired-disk preparation can use this copied observer image unchanged.
set -eu
if [ "$#" -ne 1 ]; then
    echo 'usage: prepare_paired_observe.sh tmp/systemd-diag.XXXXXXXX/root-diagnostic.img' >&2
    exit 2
fi
root_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
cd "$root_dir"
source_image=$(realpath "$1")
case "$source_image" in
    "$root_dir"/tmp/systemd-diag.*/root-diagnostic.img) ;;
    *) echo 'refusing source outside disposable systemd diagnostic directory' >&2; exit 2;;
esac
source_dir=$(dirname "$source_image")
test -d "$source_dir/graphics-stage" && test ! -L "$source_dir/graphics-stage"
sha256sum -c --status "$source_dir/graphics-stage-sha256.txt"
observer_output=$(sh tools/graphics/stock_systemd_adapter/observe/prepare_observe.sh "$source_image")
observer_image=${observer_output#GR86_SYSTEMD_OBSERVER_READY=}
test "$observer_output" = "GR86_SYSTEMD_OBSERVER_READY=$observer_image"
case "$observer_image" in
    "$root_dir"/tmp/systemd-diag.*/root-diagnostic.img) ;;
    *) echo 'observer output escaped workspace' >&2; exit 2;;
esac
out=$(dirname "$observer_image")
test ! -e "$out/graphics-stage"
cp -a "$source_dir/graphics-stage" "$out/graphics-stage"
sed "s#$source_dir/graphics-stage/#$out/graphics-stage/#g" \
    "$source_dir/graphics-stage-sha256.txt" > "$out/graphics-stage-sha256.txt"
sha256sum -c --status "$out/graphics-stage-sha256.txt"
test "$(stat -c %s "$observer_image")" -eq 3670016000
grep -qx 'A14_STOCK_SYSTEMD_OBSERVERS=1' "$out/observer-ready.txt"
printf '%s\n' \
    'A14_PAIRED_LINUX_OBSERVER_COPY=1' \
    'STOCK_SERVICE_ORDER_UNCHANGED=1' \
    'DLT_FILES_PRIVATE=/log/gr86-observe.<pid>.dlt' \
    > "$out/paired-observer-ready.txt"
sha256sum "$observer_image" "$out/graphics-stage-sha256.txt" \
    "$out/paired-observer-ready.txt"
printf 'GR86_PAIRED_LINUX_OBSERVER_READY=%s\n' "$observer_image"
