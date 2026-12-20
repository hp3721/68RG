#!/bin/sh
# Both virtio NICs are present at kernel init, before the udev listeners.
# Identify the emulator's card by its unique virtual address. No daemon,
# default route, AP, DHCP, forwarding, Bluetooth or changes to the factory NIC.
set -eu
exec >/dev/ttyS0 2>/dev/null
fail() { printf 'GR86_PROJECTION_LINK state=%s\n' "$1"; exit 1; }
nic=
for path in /sys/class/net/*; do
    test -r "$path/address" || continue
    test "$(/bin/cat "$path/address")" = 02:47:52:38:36:01 || continue
    test -z "$nic" || fail duplicate
    nic=${path##*/}
done
case "$nic" in
    '') fail absent ;;
    eth[0-9]|wlan0|eth_wifi) ;;
    *) fail unrecognized_name ;;
esac
case "$(/usr/bin/readlink -f "/sys/class/net/$nic/device/driver")" in
    */virtio/drivers/virtio_net) ;;
    *) fail driver_unknown ;;
esac
if test "$nic" != wlan0; then
    test ! -e /sys/class/net/wlan0 || fail already_owned
    /sbin/ip link set dev "$nic" name wlan0 || fail rename_failed
fi
test "$(/bin/cat /sys/class/net/wlan0/address)" = 02:47:52:38:36:01 || fail address_changed
/sbin/ip addr add 192.0.2.1/24 dev wlan0 || fail address_failed
/sbin/ip link set wlan0 up || fail link_failed
echo 'GR86_PROJECTION_LINK state=configured'
case " $(/bin/cat /proc/cmdline) " in
    *" gr86.receiver_link=1 "*)
        # This is the emulated media NIC, with no clock or controller fixture.
        /bin/sh /opt/gr86-emulator/receiver-network.sh || fail receiver_unavailable
        exit 0 ;;
esac
case " $(/bin/cat /proc/cmdline) " in
    *" gr86.controller_fixture=1 "*)
        # Only in the headless loopback fixture. The passive link does not
        # request any services. This script has already verified virtio_net.
        /bin/sh /opt/gr86-emulator/controller-network.sh || fail fixture_unavailable ;;
esac
