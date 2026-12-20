#!/bin/sh
# Run from the GR86 root. Build only, never launch a guest or the probe.
# Give an existing caller-owned directory beneath tmp, as for build_compositor.sh.
set -eu
test "$#" -eq 1
stage=$(realpath -e -- "$1")
case "$stage" in "$(pwd -P)"/tmp/*) ;; *) exit 2 ;; esac
out="$stage/gr86-clock-check"
test -d "$stage" && test ! -e "$out" && test ! -L "$out" || exit 2
export TMPDIR="$stage" LC_ALL=C
lib=tmp/broker-libs/libc-2.24.so
hash=e95254b1a3565b7ca44508f90cbcedccf8d4eea353d19f7c9470c560daba7083
test "$(sha256sum "$lib" | cut -d' ' -f1)" = "$hash" || exit 2
tmp=$(mktemp "$stage/.clock-check.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT
gcc -m64 -march=x86-64 -std=c11 -O2 -Wall -Wextra -Werror -fPIE -pie \
    -fstack-protector-strong -nostdlib "$(gcc -print-file-name=Scrt1.o)" \
    tools/graphics/stock_systemd_adapter/clock_check.c \
    -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--allow-shlib-undefined \
    -Ltmp/broker-libs -l:libc-2.24.so -o "$tmp"
readelf -h "$tmp" | grep -q 'Machine:.*X86-64'
readelf -l "$tmp" | grep -Fq '[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]'
test "$(readelf -d "$tmp" | awk '/NEEDED/ {print $NF}')" = '[libc.so.6]'
if readelf -d "$tmp" | grep -Eq 'RPATH|RUNPATH|TEXTREL'; then exit 2; fi
# Compare every versioned import to the actual guest libc export table.
readelf --dyn-syms --wide "$lib" "$tmp" | awk '
    /^File: / { file++; next }
    file == 1 && $7 != "UND" && $8 ~ /@GLIBC_/ {
        sub(/@@/, "@", $8)
        exported[$8] = 1
    }
    file == 2 && $7 == "UND" && $5 == "GLOBAL" {
        if (!($8 in exported)) bad = 1
        count++
    }
    END { if (file != 2 || count == 0 || bad) exit 2 }
'
chmod 755 "$tmp"
mv -n -- "$tmp" "$out"
test ! -f "$tmp"
sha256sum "$out"
