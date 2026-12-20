#!/bin/sh
# Only the dedicated QEMU LAN. The two virtual endpoints are fixed by
# a14_projection_link.py and a14_selected_controller.py. No AP, routing,
# host firewall changes or policy file edits. This is never installed on a car.
set -eu
test "$#" = 0
cmdline=" $(/bin/cat /proc/cmdline) "
case "$cmdline" in
    *" gr86.controller_fixture="*|*" gr86.clock_port="*) exit 1 ;;
    *" gr86.receiver_link=1 "*) ;;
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
# encode_answer() uses the gateway as the UDP source. Only its A record
# points at .11, the guestfwd address. Clock responses must be replies to
# an existing datagram from the receiver's own UDP 6020 socket.
/usr/sbin/iptables-restore --noflush <<'RECEIVER'
*filter
-A INPUT -i wlan0 -s 192.0.2.2/32 -d 224.0.0.251/32 -p udp --sport 5353 --dport 5353 -j ACCEPT
-A INPUT -i wlan0 -s 192.0.2.11/32 -d 192.0.2.1/32 -p tcp --sport 19701 -m state --state ESTABLISHED -j ACCEPT
-A INPUT -i wlan0 -s 192.0.2.2/32 -d 192.0.2.1/32 -p tcp --dport 7000 -j ACCEPT
-A INPUT -i wlan0 -s 192.0.2.2/32 -d 192.0.2.1/32 -p tcp --dport 5001 -j ACCEPT
-A INPUT -i wlan0 -s 192.0.2.2/32 -d 192.0.2.1/32 -p tcp --dport 6030 -j ACCEPT
-A INPUT -i wlan0 -s 192.0.2.2/32 -d 192.0.2.1/32 -p udp --dport 6020 -m state --state ESTABLISHED -j ACCEPT
COMMIT
RECEIVER
case "$cmdline" in
    *" gr86.projection_phone=1 "*)
        # Only in the separately selected paired phone image. Keep the
        # restrict=on NIC with no default route. One loopback-only inbound
        # handoff, replies from the optional standby controller and three
        # replies to local emulator device clients.
        /usr/sbin/iptables-restore --noflush <<'PHONE'
*filter
-A INPUT -i wlan0 -s 192.0.2.2/32 -d 192.0.2.1/32 -p tcp --dport 7083 -j ACCEPT
-A INPUT -i wlan0 -s 192.0.2.11/32 -d 192.0.2.1/32 -p tcp --sport 19705 -m state --state ESTABLISHED -j ACCEPT
-A INPUT -i wlan0 -s 192.0.2.12/32 -d 192.0.2.1/32 -p tcp --sport 19702 -m state --state ESTABLISHED -j ACCEPT
-A INPUT -i wlan0 -s 192.0.2.13/32 -d 192.0.2.1/32 -p tcp --sport 19703 -m state --state ESTABLISHED -j ACCEPT
-A INPUT -i wlan0 -s 192.0.2.14/32 -d 192.0.2.1/32 -p tcp --sport 19704 -m state --state ESTABLISHED -j ACCEPT
COMMIT
PHONE
        echo 'GR86_PROJECTION_NETWORK scope=virtual'
        ;;
esac
echo 'GR86_RECEIVER_NETWORK scope=virtual mode=paired'
