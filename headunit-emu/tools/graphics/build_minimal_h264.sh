#!/bin/sh
# Emulator-only H.264 FFmpeg 3.2 libraries for A14 GStreamer 1.10 gst-libav.
set -eu
cd "$(dirname "$0")/../.."
deps=tmp/graphics-deps/video-software
source_tar="$deps/ffmpeg_3.2.14.orig.tar.xz"
source_dir="$deps/ffmpeg-3.2.14"
prefix="$(pwd)/$deps/minimal24"
sysroot="$(pwd)/$deps/sysroot"
printf '%s  %s\n' \
    a0047aa0215538a13d10da2fe48674af574e8e94b7ecf3071bdf1addb056be92 \
    "$source_tar" | sha256sum -c --status -
test -f "$source_dir/configure"
test -f "$sysroot/usr/include/stdio.h"
(cd "$source_dir" &&
    ./configure --prefix="$prefix" \
        --extra-cflags="--sysroot=$sysroot" \
        --extra-ldflags="--sysroot=$sysroot -L$sysroot/usr/lib/x86_64-linux-gnu -L$sysroot/lib/x86_64-linux-gnu" \
        --disable-everything --disable-programs --disable-doc --disable-debug \
        --disable-static --enable-shared --disable-asm --disable-network \
        --disable-hwaccels --disable-iconv --disable-zlib --disable-bzlib \
        --disable-lzma --disable-xlib --disable-libxcb --disable-avdevice \
        --enable-avcodec --enable-avformat --enable-avfilter --enable-avutil \
        --enable-swresample --enable-swscale --enable-decoder=h264 \
        --enable-parser=h264 --enable-demuxer=h264 --enable-protocol=file &&
    make -j2 && make install)
readelf -d "$prefix/lib/libavcodec.so.57" | grep -q 'SONAME.*libavcodec.so.57'
echo 'GR86 emulator H.264 libraries built'
