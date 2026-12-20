#!/bin/sh
# A14 diagnostic only. Build beside a staged guest application, never in
# a system library path. This module has no player, radio or MFi imports.
set -eu
test "$#" -eq 1
dir=$(realpath -e -- "$1")
case "$dir" in "$(pwd -P)"/tmp/*) ;; *) exit 2 ;; esac
export TMPDIR="$dir" LC_ALL=C
target="$dir/libgr86-iap-detection.so"
test -d "$dir" && test ! -e "$target" && test ! -L "$target" || exit 2
lib=tmp/broker-libs
aaam=tmp/a14/disassembly/5130-libaaam.so-26071f406d.elf
sha256sum -c --status - <<EOF
26071f406df3c25d7c2ad10e61dd15807bc50a55f930f112d75b6a9e0d5831ac  $aaam
d6a69d6afdeec733ffdd1841a9b0cc7a015531de01b1f959505fec2430cd370e  $lib/libdl-2.24.so
e95254b1a3565b7ca44508f90cbcedccf8d4eea353d19f7c9470c560daba7083  $lib/libc-2.24.so
EOF
readelf -rW "$aaam" | grep -Eq 'R_X86_64_JUMP_SLOT +[0-9a-f]+ Aaam_iap_DeviceDetection \+ 0$'
readelf --dyn-syms -W "$aaam" | grep -Eq 'FUNC +GLOBAL +DEFAULT +[0-9]+ Aaam_iap_DeviceDetection$'
build=$(mktemp "$dir/.iap-detection.XXXXXXXX")
trap 'rm -f -- "$build"' EXIT
cp=patches/carplay-session
gcc -m64 -march=x86-64 -std=c11 -O2 -Wall -Wextra -Werror -fPIC -fvisibility=hidden \
    -ffunction-sections -fdata-sections -fstack-protector-strong -shared -nostdlib \
    -Wl,-z,defs,-z,now,-z,relro,-z,noexecstack,--gc-sections \
    -Wl,-soname,libgr86-iap-detection.so -I"$cp" \
    tools/graphics/stock_systemd_adapter/observe/iap-detection.c \
    "$cp/telephone.c" "$cp/peer.c" -L"$lib" -l:libdl-2.24.so -l:libc-2.24.so \
    -o "$build"
test "$(readelf --dyn-syms -W "$build" | awk '$5=="GLOBAL" && $7!="UND" {print $8}')" = Aaam_iap_DeviceDetection
test "$(readelf -d "$build" | awk '/NEEDED/ {print $NF}')" = '[libdl.so.2]
[libc.so.6]'
if readelf -d "$build" | grep -Eq 'RPATH|RUNPATH|TEXTREL'; then exit 2; fi
chmod 0644 "$build"
mv -n -- "$build" "$target"
test ! -e "$build"
sha256sum "$target"
