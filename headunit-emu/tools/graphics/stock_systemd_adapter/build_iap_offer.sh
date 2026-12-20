#!/bin/sh
# Separate emulator profiles. Never link the simulated capability provider
# into the paired phone profile or write to the production build directory.
set -eu
case "$#:${2-}" in
    1:) provider=virtual-offer ;;
    2:projection) provider=projection-offer ;;
    *) exit 2 ;;
esac
dir=$(realpath -e -- "$1")
test "$(dirname "$dir")" = "$(pwd -P)/tmp" || exit 2
basename "$dir" | grep -Eq '^(stock-linux-pair|virtual-offer)\.[A-Za-z0-9]{8}$'
export TMPDIR="$dir" LC_ALL=C
target="$dir/libgr86-$provider.so"
test -d "$dir" && test ! -e "$target" && test ! -L "$target" || exit 2
lib=tmp/broker-libs
player=tmp/a14/disassembly/16006-iPodPlayerCore.out-67f05f38f3.elf
sha256sum -c --status - <<EOF
67f05f38f37380ebf78b93e87590fbf1a5a9e86e5a63069ecb8d587705c30dec  $player
aa682ccbbf833bacdbb0424533fff854a5acad5a1b703520d1d9da1ff1b402f6  $lib/libipod-iap2-interface.so
3924544edf5f054c824a9502435800c3cd9f088e445b9ec6f59c931850b4f501  $lib/libipod-iap2-session.so
d6a69d6afdeec733ffdd1841a9b0cc7a015531de01b1f959505fec2430cd370e  $lib/libdl-2.24.so
e95254b1a3565b7ca44508f90cbcedccf8d4eea353d19f7c9470c560daba7083  $lib/libc-2.24.so
EOF
readelf -rW "$player" | grep -Eq 'R_X86_64_JUMP_SLOT +[0-9a-f]+ iAP2ServiceDeviceDiscovered \+ 0$'
build=$(mktemp "$dir/.virtual-offer.XXXXXXXX")
trap 'rm -f -- "$build"' EXIT
cp=patches/carplay-session
prod=patches/carplay-production
gcc -m64 -march=x86-64 -std=c11 -O2 -Wall -Wextra -Werror -fPIC -fvisibility=hidden \
    -ffunction-sections -fdata-sections -fstack-protector-strong -shared -nostdlib \
    -Wl,-z,defs,-z,now,-z,relro,-z,noexecstack,--gc-sections \
    -Wl,-soname,"libgr86-$provider.so" -Wl,--version-script="$prod/exports.map" -I"$prod" \
    "$prod/player.c" "$prod/owner_capability.c" "$cp/registration.c" "$cp/identification.c" \
    "tools/graphics/stock_systemd_adapter/observe/$provider.c" \
    -L"$lib" -l:libipod-iap2-session.so -l:libipod-iap2-interface.so \
    -l:libdl-2.24.so -l:libc-2.24.so -o "$build"
test "$(readelf --dyn-syms -W "$build" | awk '$5=="GLOBAL" && $7!="UND" && $4=="FUNC" {print $8}')" = iAP2ServiceDeviceDiscovered@@GR86_PLAYER_1
if readelf -d "$build" | grep -Eq 'RPATH|RUNPATH|TEXTREL'; then exit 2; fi
test "$(readelf -d "$build" | awk '/NEEDED/ {print $NF}')" = '[libipod-iap2-session.so]
[libipod-iap2-interface.so]
[libdl.so.2]
[libc.so.6]'
chmod 0644 "$build"
mv -n -- "$build" "$target"
test ! -e "$build"
sha256sum "$target"
