#!/bin/sh
# Observation and optional one-shot display check for the isolated A14
# pair. No phone, IPC receiver commands, layer changes or window selection.
set -u
umask 077
ulimit -c 0
export LC_ALL=C
dir=/opt/gr86-emulator/video
exec >/dev/ttyS0 2>/dev/null
case "${1:-}" in
    observe) exec "$dir/observer" ;;
    surface) test -f "$dir/surface.264" || exit 2 ;;
    *) exit 2 ;;
esac

exercise() {
    # Plugin discovery may take much longer than the video. Keep the read-only
    # observer running and take another idle snapshot immediately before use.
    echo 'GR86_VIDEO_SURFACE phase=loading'
    if ! /usr/bin/gst-inspect-1.0 waylandsink >/dev/null; then
        echo 'GR86_VIDEO_SURFACE phase=unknown reason=plugin'
        return 1
    fi
    if ! "$dir/observer" --check-idle >/dev/null; then
        echo 'GR86_VIDEO_SURFACE phase=skipped reason=busy_or_unknown'
        return 1
    fi
    echo 'GR86_VIDEO_SURFACE phase=starting'
    # Only this file source needs a clock. With sync=false the entire 120-frame
    # fixture can be created and destroyed between adjacent IVI stats samples.
    /usr/bin/gst-launch-1.0 -q filesrc location="$dir/surface.264" \
        '!' video/x-h264,stream-format=byte-stream,framerate=10/1 \
        '!' h264parse '!' avdec_h264 '!' videoconvert '!' video/x-raw,format=BGRA \
        '!' waylandsink sync=true qos=false use-subsurface=false surface-id=5633 >/dev/null
    printf 'GR86_VIDEO_SURFACE phase=exited code=%s\n' "$?"
}

# The monitor supplies only fixed metadata. An occupied or uncertain first
# sample cancels this test permanently. Idle is an observation, not a lease.
"$dir/observer" | (
    started=0
    ready=0
    idle=0
    while IFS= read -r line; do
        case "$line" in GR86_IVI_*) printf '%s\n' "$line" ;; *) continue ;; esac
        case "$line" in
            GR86_IVI_READY=1) ready=1 ;;
            GR86_IVI_IDLE=1) idle=1 ;;
            GR86_IVI_READY=0|GR86_IVI_IDLE=0) started=1 ;;
            'GR86_IVI_SURFACE '*'id=4097 present=1 '*)
                if test "$started" = 0 && test "$ready" = 1 && test "$idle" = 1; then
                    started=1
                    exercise &
                fi ;;
        esac
    done
)
