#!/bin/sh
# Extract only private observer files from a stopped paired Linux scratch log
# disk. debugfs opens the image read-only; no firmware or guest image is edited.
set -eu
if [ "$#" -ne 1 ]; then
    echo 'usage: extract_paired_linux_observer.sh tmp/stock-linux-pair.XXXXXXXX/vdf.img' >&2
    exit 2
fi
root_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
cd "$root_dir"
disk=$(realpath "$1")
case "$disk" in
    "$root_dir"/tmp/stock-linux-pair.*/vdf.img) ;;
    *) echo 'refusing log disk outside disposable paired Linux directory' >&2; exit 2;;
esac
test -f "$disk" && test ! -L "$disk"
test "$(stat -c %s "$disk")" -eq 67108864
umask 077
out=$(mktemp -d "$root_dir/tmp/linux-observer.XXXXXXXX")
debugfs -R 'ls -p /' "$disk" > "$out/root-listing.private.txt" 2> "$out/debugfs-errors.private.txt"
if ! awk -F/ '$2 == 2 && $6 == "." { found=1 } END { exit !found }' \
    "$out/root-listing.private.txt"; then
    echo 'observer disk root directory unreadable; inspect the private debugfs error log' >&2
    exit 1
fi
awk -F/ '$6 ~ /^gr86-state-[0-9]+\.txt$/ { print $6 }' \
    "$out/root-listing.private.txt" | sort -u | while IFS= read -r name; do
        debugfs -R "dump /$name $out/$name" "$disk" >> "$out/debugfs-errors.private.txt" 2>&1
        test -s "$out/$name"
    done
awk -F/ '$6 == "gr86-observe.dlt" || $6 ~ /^gr86-observe\.[0-9]+\.dlt$/ { print $6 }' \
    "$out/root-listing.private.txt" | sort -u | while IFS= read -r name; do
        debugfs -R "dump /$name $out/$name" "$disk" \
            >> "$out/debugfs-errors.private.txt" 2>&1
        test -f "$out/$name"
    done
count=$(find "$out" -maxdepth 1 -name 'gr86-state-*.txt' -type f | wc -l)
printf 'GR86_LINUX_OBSERVER_EXTRACT=%s\n' "$out"
printf 'GR86_LINUX_OBSERVER_STATE_FILES=%s\n' "$count"
if find "$out" -maxdepth 1 -name 'gr86-observe*.dlt' -type f -size +0c \
    | grep -q .; then
    printf 'GR86_LINUX_OBSERVER_PRIVATE_DLT=1\n'
else
    printf 'GR86_LINUX_OBSERVER_PRIVATE_DLT=0\n'
fi
