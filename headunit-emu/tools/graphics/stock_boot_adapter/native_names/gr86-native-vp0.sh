#!/bin/sh
# Opt-in diagnostic board, one private virtio NIC. Invoke "prepare" once
# after the FHI startup script, before either app or guest setup starts.
# "verify" is read-only. Never modify a different or ambiguous interface.
adapter=/dev/shmem/loaderfat/adapter
gr86_fail() {
    echo "GR86_NATIVE_VP0=$1"
    exit 1
}
gr86_check_interface() {
    gr86_info=$(/sbin/ifconfig "$1" 2>/dev/null) || gr86_fail "$1-missing"
    gr86_nic=$1
    gr86_link=no
    gr86_ipv4=no
    # Split native output on whitespace only. Keep globbing disabled and
    # never pass observed fields to another process or the status log.
    set -f
    set -- $gr86_info
    test "$1" = "$gr86_nic:" || gr86_fail "$gr86_nic-name"
    case "$2" in
        flags=*'<UP,'*|flags=*'<UP>') ;;
        *) gr86_fail "$gr86_nic-down" ;;
    esac
    while test "$#" -gt 0; do
        case "$1" in
            a0:b0:c0:d0:e0:f0|A0:B0:C0:D0:E0:F0) gr86_link=yes ;;
            inet)
                if test "$2" = 172.16.21.2 && test "$3" = netmask; then
                    case "$4" in
                        0xffffff00|0xFFFFFF00|255.255.255.0) gr86_ipv4=yes ;;
                    esac
                fi ;;
        esac
        shift
    done
    test "$gr86_link" = yes || gr86_fail "$gr86_nic-link-address"
    test "$gr86_ipv4" = yes || gr86_fail "$gr86_nic-ipv4"
}

test "$#" -eq 1 || gr86_fail usage
test -f "$adapter/gr86-native-vp0.sh" && test -x /sbin/ifconfig ||
    gr86_fail board
case "$1" in
    prepare)
        if /sbin/ifconfig vp0 >/dev/null 2>&1; then
            gr86_fail target-occupied
        fi
        gr86_check_interface vt0
        /sbin/ifconfig vt0 name vp0 >/dev/null 2>&1 || gr86_fail rename
        ;;
    verify) ;;
    *) gr86_fail usage ;;
esac
if /sbin/ifconfig vt0 >/dev/null 2>&1; then
    gr86_fail source-still-present
fi
gr86_check_interface vp0
echo GR86_NATIVE_VP0=verified
