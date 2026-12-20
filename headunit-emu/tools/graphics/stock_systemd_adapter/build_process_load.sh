#!/bin/sh
# Build from the project root into an existing private tmp directory.
set -eu
test "$#" -eq 1 || test "$#" -eq 2
stage=$(realpath -e -- "$1")
case "$stage" in "$(pwd -P)"/tmp/*) ;; *) exit 2 ;; esac
needed='[libc.so.6]'
plugin=
session=
session_symbols='^$'
symbols='^(iAP2(Link|Packet)|kIap2Packet)'
profile=${2-process-load}
case "$profile" in
    process-load) out="$stage/gr86-process-load"; src=process_load.c ;;
    udp-check) out="$stage/gr86-udp-check"; src=projection/udp_check.c ;;
    tel-profile) out="$stage/gr86-tel-profile"; src=observe/telephone-profile.c ;;
    rx-entries) out="$stage/gr86-rx-entries"; src=observe/rx-entries.c ;;
    phone-port) out="$stage/gr86-phone-port"; src=projection/phone-port.c ;;
    iap-client|iap-route|iap-projection)
        out="$stage/gr86-iap-client"
        src=observe/iap-client.c
        plugin=tmp/a14/disassembly/1682-libipod-iap2-interface.so-aa682ccbbf.elf
        test "$(sha256sum "$plugin" | cut -d' ' -f1)" = \
            aa682ccbbf833bacdbb0424533fff854a5acad5a1b703520d1d9da1ff1b402f6
        symbols='^iAP2Service(Initialize|Deinitialize|HandleEvents)$'
        needed='[libipod-iap2-interface.so]
[libc.so.6]'
        if test "$profile" = iap-projection; then
            session=tmp/broker-libs/libipod-iap2-session.so
            test "$(sha256sum "$session" | cut -d' ' -f1)" = \
                3924544edf5f054c824a9502435800c3cd9f088e445b9ec6f59c931850b4f501
            symbols='^iAP2Service(Initialize|Deinitialize|HandleEvents|InitDeviceStructure|DeInitDeviceStructure|InitDeviceConnection|SendMessageToDevice)$'
            session_symbols='^iAP2(FillMsgBufiAP2Header|(CalcLength|FillMsgBuf)iAP2AccessoryWiFiConfigurationInformationParameter)$'
            needed='[libipod-iap2-interface.so]
[libipod-iap2-session.so]
[libc.so.6]'
        fi
        ;;
    phone-link)
        out="$stage/gr86-phone-link"
        src=projection/phone-port.c
        plugin=tmp/a14/disassembly/1706-libipod-iap2-linklayer.so-520b6949b8.elf
        test "$(sha256sum "$plugin" | cut -d' ' -f1)" = \
            520b6949b8067185b62326a87b9a2074ea2abff6d898086343603f6593c81dd0
        needed='[libipod-iap2-linklayer.so]
[libc.so.6]'
        ;;
    *) exit 2 ;;
esac
test -d "$stage" && test ! -e "$out" && test ! -L "$out" || exit 2
export TMPDIR="$stage" LC_ALL=C
lib=tmp/broker-libs/libc-2.24.so
test "$(sha256sum "$lib" | cut -d' ' -f1)" = \
    e95254b1a3565b7ca44508f90cbcedccf8d4eea353d19f7c9470c560daba7083 || exit 2
tmp=$(mktemp "$stage/.process-load.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT
set --
if test "$src" = observe/iap-client.c; then
    cp=patches/carplay-session
    if test "$profile" = iap-route || test "$profile" = iap-projection; then
        set -- -DGR86_IAP_ROUTE tools/graphics/stock_systemd_adapter/observe/iap-route-watch.c
    fi
    if test "$profile" = iap-projection; then
        set -- "$@" -DGR86_IAP_PROJECTION -Itools/bench \
            -DGR86_IAP_TRANSPORT_COUNTS -Itools/graphics/stock_systemd_adapter/observe \
            tools/graphics/stock_systemd_adapter/observe/iap-transport-counts.c \
            tools/graphics/stock_systemd_adapter/observe/iap-projection.c \
            tools/bench/live_wifi_observer.c tools/bench/live_wifi_credential.c "$cp/wifi.c"
    fi
    set -- -ffunction-sections -fdata-sections -Wl,--gc-sections -I"$cp" \
        "$cp/broker.c" "$cp/phone.c" "$cp/session.c" "$cp/peer.c" "$@" "$plugin"
    if test -n "$session"; then set -- "$@" "$session"; fi
elif test -n "$plugin"; then
    set -- -DGR86_PHONE_LINK tools/graphics/stock_systemd_adapter/projection/phone-link.c "$plugin"
fi
gcc -m64 -march=x86-64 -std=c11 -O2 -Wall -Wextra -Werror -fPIE -pie \
    -fstack-protector-strong -nostdlib "$(gcc -print-file-name=Scrt1.o)" \
    "tools/graphics/stock_systemd_adapter/$src" "$@" \
    -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--allow-shlib-undefined \
    -Ltmp/broker-libs -l:libc-2.24.so -o "$tmp"
readelf -h "$tmp" | grep -q 'Machine:.*X86-64'
readelf -l "$tmp" | grep -Fq '[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]'
test "$(readelf -d "$tmp" | awk '/NEEDED/ {print $NF}')" = "$needed"
if readelf -d "$tmp" | grep -Eq 'RPATH|RUNPATH|TEXTREL'; then exit 2; fi
set -- "$lib"
if test -n "$plugin"; then set -- "$@" "$plugin"; fi
if test -n "$session"; then set -- "$@" "$session"; fi
readelf --dyn-syms --wide "$@" "$tmp" | awk -v target="$(($# + 1))" -v allowed="$symbols" -v encoder="$session_symbols" '
    /^File: / { file++; next }
    file == 1 && $7 != "UND" && $8 ~ /@GLIBC_/ {
        sub(/@@/, "@", $8)
        exported[$8] = 1
    }
    file == 2 && target >= 3 && $7 != "UND" && $5 == "GLOBAL" && $8 ~ allowed {
        exported[$8] = 1
    }
    file == 3 && target == 4 && $7 != "UND" && $5 == "GLOBAL" && $8 ~ encoder {
        exported[$8] = 1
    }
    file == target && $7 == "UND" && $5 == "GLOBAL" {
        if (!($8 in exported)) bad = 1
        count++
    }
    END { if (file != target || count == 0 || bad) exit 2 }
'
chmod 755 "$tmp"
mv -n -- "$tmp" "$out"
test ! -f "$tmp"
sha256sum "$out"
