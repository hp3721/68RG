# Sourced at the end of the emulator snapshot, after the per-service lines.
# Report only a validated local ifindex. No address, wireless identity or
# wireless credential from the host or phone ever enters the guest report.
case " $(/bin/cat /proc/cmdline) " in
    *" gr86.receiver_link=1 "*)
        (
            set -eu
            interface_index() {
                test "$(/bin/cat /sys/class/net/wlan0/address)" = 02:47:52:38:36:01 &&
                test "$(/bin/cat /sys/class/net/eth_inter/address)" = a0:b0:c0:d0:e0:f1 &&
                test "$(/usr/bin/readlink -f /sys/class/net/wlan0/device/driver)" = /sys/bus/virtio/drivers/virtio_net &&
                /sbin/ip -4 addr show dev wlan0 |
                    /usr/bin/awk '$1=="inet" {n++; if ($2=="192.0.2.1/24") ok=1} END {exit !(n==1 && ok)}' &&
                /usr/bin/awk '$1=="wlan0" && $2=="00000000" {def=1}
                    $1=="wlan0" && toupper($2)=="000200C0" && toupper($8)=="00FFFFFF" {localnet=1}
                    END {exit !(localnet && !def)}' /proc/net/route &&
                /usr/bin/awk 'NR==1 {a=$1} NR==2 {b=$1}
                    END {if (NR!=2 || a !~ /^[1-9][0-9]*$/ || b !~ /^[1-9][0-9]*$/ ||
                             a>4294967295 || b>4294967295 || a==b) exit 1; print b}' \
                    /sys/class/net/eth_inter/ifindex /sys/class/net/wlan0/ifindex
            }
            index=$(interface_index) || index=unknown
            printf 'GR86_RECEIVER_IFACE t=%s ifindex=%s\n' "$uptime_seconds" "$index"
        ) >/dev/ttyS0 2>/dev/null || :
        ;;
esac
