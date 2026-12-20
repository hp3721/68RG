#!/usr/bin/env bash
# Run from the kit root in an MSYS2 MINGW64 shell. No QEMU invocation.
set -euo pipefail
cd "$(dirname "$0")/../../.."
root=$PWD
[[ "$root" != *' '* && "$root" != *','* && "$MSYSTEM" == MINGW64 ]] ||
    { echo 'Use a short workspace in the MSYS2 MINGW64 shell.' >&2; exit 2; }
for tool in python.exe zstd gcc objdump.exe ninja pkg-config cygpath; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
py=$(command -v python.exe)
"$py" -IB -c 'import sys; assert sys.platform == "win32" and sys.version_info >= (3, 11)'
helper=tools/graphics/portable/windows_build.py
src=$root/tmp/qemu-hydra-src/qemu-lf
work=$("$py" -IB "$helper" new)
[[ "$work" =~ ^tmp/qw\.[a-z0-9_]{8}$ ]]
w=$root/$work
echo "Preparing $work"
export HOME="$w" XDG_CACHE_HOME="$w/.cache" TMPDIR="$w"
export TEMP="$(cygpath -w "$w")" TMP="$(cygpath -w "$w")"
export PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
"$py" -IB "$helper" prepare "$work" "$@"
export PATH="$w/mingw64/bin:/mingw64/bin:/usr/bin"
export PKG_CONFIG_PATH="$(cygpath -m "$w")/mingw64/lib/pkgconfig;$(cygpath -m "$w")/mingw64/share/pkgconfig"
mkdir "$w/build"
(
    cd "$w/build"
    bash "$src/configure" --target-list=x86_64-softmmu \
        --disable-download --disable-docs --disable-tools --disable-guest-agent \
        --disable-werror --disable-tcg --enable-whpx --enable-slirp \
        --enable-gtk --enable-pixman --disable-debug-info --disable-rust \
        --disable-plugins --disable-install-blobs --disable-gio --disable-sdl \
        --enable-fdt=system \
        --extra-cflags="-I$(cygpath -m "$w")/mingw64/include" \
        --extra-ldflags="-L$(cygpath -m "$w")/mingw64/lib"
    ninja -j "${JOBS:-4}" qemu-system-x86_64.exe
)
exe="$work/build/qemu-system-x86_64.exe"
sha=$(sha256sum "$exe" | cut -d' ' -f1)
printf 'Linked Windows SHA256 %s\n' "$sha"
"$py" -IB "$helper" install "$work" "$sha"
