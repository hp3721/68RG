#!/bin/sh
# The controller fixture runs once per boot. No traffic on the factory
# link. Let the kernel choose a free port, never bind the receiver's 6020.
set -eu
case " $(/bin/cat /proc/cmdline) " in
    *" gr86.controller_fixture=1 "*) ;;
    *) exit 0 ;;
esac
test "$(/bin/cat /sys/class/net/wlan0/address)" = 02:47:52:38:36:01
case "$(/usr/bin/readlink -f /sys/class/net/wlan0/device/driver)" in
    */virtio/drivers/virtio_net) ;;
    *) exit 1 ;;
esac
exec >/dev/ttyS0 2>/dev/null
# This service is ordered after the stock Type=notify receiver. Reuse the
# normal listener evidence now, without waiting for a periodic snapshot.
read -r uptime_value _ </proc/uptime
uptime_seconds=${uptime_value%%.*}
out=/dev/ttyS0
. /opt/gr86-emulator/phone-services.sh
echo 'GR86_CONNECTED_UDP scope=isolated result=checking_route'
/sbin/ip -4 route get 192.0.2.2 |
    /usr/bin/awk '$1=="192.0.2.2" && $2=="dev" && $3=="wlan0" &&
        /src 192\.0\.2\.1([[:space:]]|$)/ {ok=1} END {exit !ok}'
read -r peer_port </run/gr86-clock-port
exec /opt/gr86-emulator/gr86-udp-check "$peer_port"
