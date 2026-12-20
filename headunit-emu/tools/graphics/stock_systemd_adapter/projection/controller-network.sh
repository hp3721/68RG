#!/bin/sh
# Isolated in-memory IPv4 service declarations for the paired QEMU fixture.
# Fixed, loopback-backed peers only. Never used on a phone or vehicle.
# No routing, forwarding, changes to existing rules, defaults or policy files.
set -eu
test "$#" = 0
case " $(/bin/cat /proc/cmdline) " in
    *" gr86.controller_fixture=1 "*) ;;
    *) exit 1 ;;
esac
test "$(/bin/cat /sys/class/net/wlan0/address)" = 02:47:52:38:36:01
case "$(/usr/bin/readlink -f /sys/class/net/wlan0/device/driver)" in
    */virtio/drivers/virtio_net) ;;
    *) exit 1 ;;
esac
/sbin/ip -4 addr show dev wlan0 |
    /usr/bin/awk '$1=="inet" {n++; if ($2=="192.0.2.1/24") ok=1} END {exit !(n==1 && ok)}'
/usr/bin/awk '$1=="wlan0" && $2=="00000000" {exit 1}' /proc/net/route
# The VM has no bridge to a host adapter. QEMU restrict=on and the two
# local forwards define the only TCP peers. The local clock gets a fresh
# loopback port on each boot. Accept only the guest-initiated exchange.
peer_port=$(/usr/bin/awk '{
    for (i=1;i<=NF;i++) if ($i ~ /^gr86[.]clock_port=/) {
        n++; fields=split($i,a,"="); p=a[2]
        if (fields!=2 || p !~ /^[1-9][0-9]*$/ || p+0<1024 || p+0>65535) bad=1
    }
} END {if (n!=1 || bad) exit 1; print p}' /proc/cmdline)
umask 077
printf '%s\n' "$peer_port" >/run/gr86-clock-port
/usr/sbin/iptables-restore --noflush <<FIXTURE
*filter
-A INPUT -i wlan0 -s 192.0.2.11/32 -d 224.0.0.251/32 -p udp --sport 5353 --dport 5353 -j ACCEPT
-A INPUT -i wlan0 -s 192.0.2.11/32 -d 192.0.2.1/32 -p tcp --sport 19701 -m state --state ESTABLISHED -j ACCEPT
-A INPUT -i wlan0 -s 192.0.2.2/32 -d 192.0.2.1/32 -p tcp --dport 7000 -j ACCEPT
-A INPUT -i wlan0 -s 192.0.2.2/32 -d 192.0.2.1/32 -p udp --sport $peer_port -m state --state ESTABLISHED -j ACCEPT
COMMIT
FIXTURE
printf 'GR86_CONTROLLER_NETWORK scope=isolated mode=fixture\n'
