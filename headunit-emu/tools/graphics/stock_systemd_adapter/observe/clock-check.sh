#!/bin/sh
# A14 paired Linux diagnostics only. Restrict output to CPU numbers and
# fixed process labels. The three-CPU mask applies only to this unit.
set -u
exec >/dev/ttyS0 2>/dev/null
export LC_ALL=C
mask() {
    value=$2
    case "$value" in ''|*[!0-9,-]*) value=unknown ;; esac
    printf 'GR86_CLOCK_MASK role=%s cpus=%s\n' "$1" "$value"
}
mask online "$(cat /sys/devices/system/cpu/online)"
mask init "$(awk '/^Cpus_allowed_list:/ {print $2}' /proc/1/status)"
mask probe "$(awk '/^Cpus_allowed_list:/ {print $2}' /proc/self/status)"
for name in AIRPlayer weston key bus_proxy; do
    for pid in $(pidof "$name"); do
        case "$pid" in ''|*[!0-9]*) continue ;; esac
        mask "$name" "$(awk '/^Cpus_allowed_list:/ {print $2}' "/proc/$pid/status")"
    done
done
exec /opt/gr86-emulator/gr86-clock-check
