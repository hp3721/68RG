#!/bin/sh
# These are the existing emulator device clients only. Give the broker,
# receiver and its EC client separate private QEMU byte streams. No identity
# assets are inputs, and no service starts during a build.
set -eu
test "$#" -eq 1
dir=$(realpath -e -- "$1")
test "$(dirname "$dir")" = "$(pwd -P)/tmp" || exit 2
basename "$dir" | grep -Eq '^(stock-linux-pair|projection-devices)\.[A-Za-z0-9]{8}$'
export TMPDIR="$dir" LC_ALL=C
lib=tmp/broker-libs
sha256sum -c --status - <<EOF
d6a69d6afdeec733ffdd1841a9b0cc7a015531de01b1f959505fec2430cd370e  $lib/libdl-2.24.so
e95254b1a3565b7ca44508f90cbcedccf8d4eea353d19f7c9470c560daba7083  $lib/libc-2.24.so
EOF
compile() {
    target=$dir/libgr86-$1.so
    shift
    test ! -e "$target" && test ! -L "$target"
    gcc -m64 -march=x86-64 -std=c11 -O2 -Wall -Wextra -Werror -fPIC \
        -shared -fstack-protector-strong -nostdlib -ffunction-sections -fdata-sections "$@" \
        -Wl,-z,now,-z,relro,-z,noexecstack,--gc-sections \
        -L"$lib" -l:libdl-2.24.so -l:libc-2.24.so -o "$target"
    readelf -h "$target" | grep -Fq 'Machine:                           Advanced Micro Devices X86-64'
    if readelf -d "$target" | grep -Eq 'RPATH|RUNPATH|TEXTREL'; then exit 2; fi
    readelf -d "$target" | awk '/NEEDED/ && $NF!="[libc.so.6]" && $NF!="[libdl.so.2]"{bad=1} END{exit bad}'
    sha256sum "$target"
}
compile iap2_service-device -DGR86_IAP_DEVICE_LAN -DGR86_PAIR_PRELOAD -DGR86_PAIR_TCP tools/bench/accessory_probe.c
compile carplay-device -DGR86_RECEIVER_DEVICE_LAN -DGR86_PAIR_PRELOAD -DGR86_PAIR_TCP tools/bench/accessory_probe.c
compile receiver-ec -DGR86_RECEIVER_DEVICE_LAN -ftls-model=initial-exec -Wl,-z,defs tools/bench/airplay_ec_auth_hook.c
