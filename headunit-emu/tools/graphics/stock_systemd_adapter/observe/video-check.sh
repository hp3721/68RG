#!/bin/sh
# Isolated decoder diagnostic. The receiver and iPhone are not clients here.
set -u
umask 077
ulimit -c 0
export LC_ALL=C
dir=/opt/gr86-emulator/video
raw=/run/gr86-video-check.$$.bgra
trap '/bin/rm -f "$raw"' EXIT
report() { printf 'GR86_VIDEO_CHECK %s\n' "$1" > /dev/ttyS0; }
if ! test -S /tmp/wayland-0; then report 'socket=missing'; exit 1; fi
report 'socket=ready'
for name in h264parse avdec_h264 videoconvert waylandsink; do
    if /usr/bin/gst-inspect-1.0 "$name" >/dev/null 2>&1; then
        report "element=$name result=ok"
    else
        code=$?
        report "element=$name result=unknown exit=$code"
        exit 1
    fi
done
# Same parser, decoder, converter and BGRA caps as the guest service. Do
# not claim the vehicle surface or affect the Home foreground for a check.
if /usr/bin/gst-launch-1.0 -q filesrc location="$dir/control.264" \
    '!' h264parse '!' avdec_h264 '!' videoconvert '!' video/x-raw,format=BGRA \
    '!' filesink location="$raw" >/dev/null 2>&1; then
    bytes=$(stat -c %s "$raw" 2>/dev/null || echo unknown)
    if test "$bytes" = 4608000; then
        report 'decoder=ok width=320 height=180 frames=20 bytes=4608000'
        exit 0
    fi
    report 'decoder=unexpected_length'
else
    code=$?
    report "decoder=unknown exit=$code"
fi
exit 1
