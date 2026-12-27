#!/bin/sh
# One service entry point. Keep each preload scoped to its intended process.
set -eu
unset LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH GR86_NATIVE_AP_ACTOR GR86_CSR_NETWORK_MODEL GR86_CSR_DRIVER_MODEL
active=false
marker=/run/gr86-carplay/active
binding=/usr/share/wireless-carplay/binding
if [ -f "$marker" ] && [ ! -L "$marker" ] && [ "$(stat -c %u "$marker")" = 0 ] &&
    [ -f "$binding" ] && [ ! -L "$binding" ] &&
    [ "$(cat "$marker")" = "$(cat /proc/sys/kernel/random/boot_id) $(cat "$binding")" ]; then
    active=true
fi
case "$1" in
    ui)
        if "$active"; then
            export LD_PRELOAD=/usr/lib64/libgr86-carplay-ui.so
        fi
        exec /usr/bin/carplay_ps
        ;;
    player)
        if "$active"; then
            export LD_PRELOAD=/usr/lib64/libgr86-carplay-player-physical.so.1
        fi
        exec /bin/iPodPlayerCore.out -d iPodPlayerDeviceDetection
        ;;
    receiver)
        if "$active"; then
            export LD_PRELOAD="/usr/lib64/libgr86-carplay-receiver-owner.so.1 /usr/lib64/libgr86-receiver-media.so"
        fi
        exec /bin/carplayd
        ;;
    usb)
        if "$active"; then
            export LD_PRELOAD=/usr/lib64/libgr86-kmod-ready.so
        fi
        exec /bin/kmodule_loader -c /etc/kmodule_loader_cfg/usb-setup.conf
        ;;
    tel)
        if "$active"; then
            exec /usr/bin/gr86-tel.sh
        fi
        exec /usr/bin/start_tel_service.sh
        ;;
    ap)
        "$active" || exit 0
        exec /usr/bin/gr86-ap-owner --wireless
        ;;
    owner)
        "$active" || exit 0
        systemctl is-active --quiet iap2_service.service
        systemctl show --property=MainPID iap2_service.service | LD_LIBRARY_PATH=/usr/lib64 /usr/bin/gr86-carplay-owner
        ;;
    *) exit 2 ;;
esac
