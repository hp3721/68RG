#!/bin/sh
# Private A14 emulator only. All targets are named function entries. The
# per-boot counter reader never enables trace recording or reads a trace.
set -efu
umask 077
test "$#" = 1
case " $(/bin/cat /proc/cmdline) " in *" gr86.projection_phone=1 "*) ;; *) exit 1 ;; esac
case " $(/bin/cat /proc/cmdline) " in *" gr86.receiver_link=1 "*) ;; *) exit 1 ;; esac
test -d /opt/gr86-emulator
trace=/sys/kernel/tracing
if test ! -e "$trace/uprobe_profile" && test -e /sys/kernel/debug/tracing/uprobe_profile; then
    trace=/sys/kernel/debug/tracing
fi
group=gr86_rx
state=/run/gr86-rx-entries
instance=$trace/instances/$group
# Hash and single executable segment checked at stage time, hash rechecked
# on the virtual guest. No argument probes, process IDs or return values.
core=/lib64/libcarplay-plugin-core.so
core_pin=b19bc7d3a0a33eeb8b54f35b5b0fb7e1c45e9ef0ae0608588f38bf3ffac9bb90
core_points='
create f6240 AirPlayReceiverSessionCreate
setup f8760 AirPlayReceiverSessionSetup
start f6e20 AirPlayReceiverSessionStart
teardown f6a40 AirPlayReceiverSessionTearDown
screen_setup fdcd0 AirPlayReceiverSessionScreen_Setup
screen_start fe7c0 AirPlayReceiverSessionScreen_StartSession
screen_stop fe750 AirPlayReceiverSessionScreen_StopSession
'
composite=/usr/lib64/libcarplay_composite.so
composite_pin=9e41e9749f76c86c61301b1ad547bab9505e40716fc2cf702980205cc8ccc5e4
composite_points='
disable_bt 13520 _ZN4adit7carplay30CCarplayAccessorControlAdapter18OnDisableBluetoothERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE
session_start 13360 _ZN4adit7carplay30CCarplayAccessorControlAdapter14OnSessionStartENS0_20CarPlayTransportTypeE
session_end 133c0 _ZN4adit7carplay30CCarplayAccessorControlAdapter12OnSessionEndEv
'
wcm=/usr/lib64/libwcm.so
wcm_pin=66a79069db2eadada3e5646a5fba23eff1d34a8472cad85bbaa02968f6822b9c
wcm_points='
disconnect 2abf50 wcm_iap_Req_Iap_Disconnect
indication 2aeaa0 wcm_iap_Spp_Disconnect_Ind
watchdog 2afa00 wcm_iap_SppDisconnectTimeoutInd
'

stop() {
    test -d "$state" || return 0
    if test -f "$state/instance"; then
        if test -e "$instance/events/$group/enable"; then
            printf '0\n' > "$instance/events/$group/enable"
        fi
        if test -d "$instance"; then /bin/rmdir "$instance"; fi
        /bin/rm -f "$state/instance"
    fi
    set -- $core_points $composite_points $wcm_points
    while test "$#" -gt 0; do
        if test -f "$state/$1"; then
            if test -e "$trace/events/$group/rx_$1"; then
                printf '%s:%s/rx_%s\n' '-' "$group" "$1" >> "$trace/uprobe_events"
            fi
            /bin/rm -f "$state/$1"
        fi
        shift 3
    done
    if test -f "$state/mounted"; then
        /bin/umount "$trace"
        /bin/rm -f "$state/mounted"
    fi
    /bin/rmdir "$state"
}

define() {
    object=$1
    test -f "$object" && test ! -L "$object" || exit 1
    test "$(/usr/bin/sha256sum "$object")" = "$2  $object"
    shift 2
    while test "$#" -gt 0; do
        : > "$state/$1"
        printf 'p:%s/rx_%s %s:0x%s\n' "$group" "$1" "$object" "$2" >> "$trace/uprobe_events"
        shift 3
    done
}

case "$1" in
    stop) stop; exit ;;
    observe) ;;
    *) exit 2 ;;
esac
/bin/mkdir "$state"
if test ! -e "$trace/uprobe_profile"; then
    /bin/mount -t tracefs -o nosuid,nodev,noexec tracefs "$trace"
    : > "$state/mounted"
fi
test ! -e "$trace/events/$group"
/bin/mkdir "$instance"
: > "$state/instance"
printf '0\n' > "$instance/tracing_on"
test "$(/bin/cat "$instance/tracing_on")" = 0
define "$core" "$core_pin" $core_points
define "$composite" "$composite_pin" $composite_points
define "$wcm" "$wcm_pin" $wcm_points
printf '1\n' > "$instance/events/$group/enable"
cd "$trace"
exec /opt/gr86-emulator/gr86-rx-entries
