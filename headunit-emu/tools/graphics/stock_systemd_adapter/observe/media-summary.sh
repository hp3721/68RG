#!/bin/sh
# One point-in-time count per local endpoint in the projection snapshot.
# Established TCP alone cannot identify the owner or prove media delivery.
(
    export LC_ALL=C
    case "${uptime_seconds-}" in ''|*[!0-9]*|????????????*) exit 0 ;; esac
    test -n "${out-}" || exit 0

    media_counts() {
        /usr/bin/awk -v addr="$1" '
            NR == 1 {
                header = ($1=="sl" && $2=="local_address" && $4=="st")
                next
            }
            NF>=10 && $4 ~ /^01$/ {
                endpoint = toupper($2)
                if (endpoint == addr ":1B58") rtsp++
                if (endpoint == addr ":1389") events++
                if (endpoint == addr ":178E") screen++
            }
            END {
                if (!header) exit 1
                printf "%d %d %d", rtsp, events, screen
            }
        ' "$2"
    }

    # x86 procfs prints 192.0.2.1 and ::ffff:192.0.2.1 in 32-bit words.
    v4=$(media_counts 010200C0 /proc/net/tcp) || v4='unknown unknown unknown'
    v6=$(media_counts 0000000000000000FFFF0000010200C0 /proc/net/tcp6) || v6='unknown unknown unknown'
    IFS=' '
    set -- $v4 $v6
    printf 'GR86_MEDIA_ESTABLISHED t=%s tcp7000_v4=%s tcp7000_v6=%s tcp5001_v4=%s tcp5001_v6=%s tcp6030_v4=%s tcp6030_v6=%s\n' \
        "$uptime_seconds" "$1" "$4" "$2" "$5" "$3" "$6" >>"$out"
) >/dev/null 2>&1 || :
