#!/bin/sh
# Revalidate before every activation.
set -eu
unset LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH
active=/run/gr86-carplay/active
state=/data/gr86-carplay
settings=/data/gr86-wireless-settings
meta=/usr/share/wireless-carplay
[ ! -L "$state" ] && [ ! -L "$settings" ] && [ ! -L /run/gr86-carplay ] || exit 2
[ ! -e "$state/disabled" ] && [ ! -L "$state/disabled" ] || exit 0
[ ! -e "$active" ] && [ ! -L "$active" ] || exit 2
awk '$2=="/run"&&$3=="tmpfs"{a=1}
     $2=="/data"&&$3=="ext4"&&$4~/(^|,)rw(,|$)/{b=1}
     $2=="/"&&$3=="ext4"&&$4~/(^|,)ro(,|$)/{c=1}
     END{exit !(a&&b&&c)}' /proc/mounts
[ "$(tr ' ' '\n' </proc/cmdline | sed -n 's/^root=//p')" = /dev/vda ] || exit 2
expected="TG1CMM160 /dev/vda $(sha256sum "$meta/MANIFEST.sha256" | cut -d' ' -f1)"
[ "$(cat "$meta/binding")" = "$expected" ] || exit 2
(cd / && sha256sum -c "$meta/MANIFEST.sha256" >/dev/null) || exit 2
/usr/bin/gr86-verify-abi.sh || exit 2
if [ ! -d "$state" ]; then mkdir -m 0700 "$state"; fi
[ "$(stat -c %u:%a "$state")" = 0:700 ] || exit 2
if [ ! -d "$settings" ]; then
    mkdir -m 0700 "$settings"
    chown 7000:7000 "$settings"
fi
[ "$(stat -c %u:%g:%a "$settings")" = 7000:7000:700 ] || exit 2
install -d -m 0755 /run/gr86-carplay
boot=$(cat /proc/sys/kernel/random/boot_id)
case "$boot" in '' | *[!0-9a-f-]*) exit 2 ;; esac
temp=$(mktemp /run/gr86-carplay/active.XXXXXXXX)
trap 'rm -f "$temp"' EXIT
printf '%s %s\n' "$boot" "$expected" >"$temp"
chmod 0644 "$temp"
mv "$temp" "$active"
trap - EXIT
