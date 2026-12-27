#!/bin/sh
set -eu
[ ! -e /run/gr86-carplay/active ] && [ ! -L /run/gr86-carplay/active ] || exit 2
stage=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
sh "$stage/check-services.sh" "$1" || exit 2
sh "$stage/check-no-holder.sh" /usr/lib64/libcsr-nme-bridge.so /usr/lib64/libgr86_tel_shim.so \
    /usr/lib64/libgr86-carplay-player-physical.so.1 /usr/lib64/libgr86-carplay-receiver-owner.so.1 \
    /usr/lib64/libgr86-receiver-media.so /usr/lib64/libgr86-carplay-ui.so || exit 2
sh "$stage/check-services.sh" "$1" || exit 2
[ "$(sha256sum /usr/bin/carplay_ps | cut -d' ' -f1)" = 1d4f94d0b67c84385a3d100739c11b7b3bc5611e97c42d8e35ccc822e8a8dfd0 ] || {
    echo "GR86_PRECHECK check=carplay_ps" >&2
    exit 2
}
[ "$(sha256sum /usr/lib64/libCarPlayServicesvcontainer.so | cut -d' ' -f1)" = a0239b22a67842afc4e6bf9420fb998d6204100250112c44015936879275be11 ] || {
    echo "GR86_PRECHECK check=CarPlayServices" >&2
    exit 2
}
[ -x /usr/sbin/xtables-multi ] || {
    echo "GR86_PRECHECK check=xtables" >&2
    exit 2
}
