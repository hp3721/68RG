#!/bin/sh
# One read-only query against the nested A14 Weston socket. Only fixed display
# metadata reaches stdout. Never persist the original scene or its diagnostics.
set -u
umask 077
ulimit -c 0
export LC_ALL=C
if [ "$#" -ne 0 ]; then exit 2; fi
if [ ! -S /tmp/wayland-0 ]; then
    printf 'GR86_SCENE status=no_socket\n'
    exit 1
fi
if [ ! -x /usr/bin/LayerManagerControl ] || [ ! -x /usr/bin/timeout ] ||
   [ ! -x /usr/bin/env ] || [ ! -x /usr/bin/awk ]; then
    printf 'GR86_SCENE status=no_tool\n'
    exit 1
fi

# A14 BusyBox 1.24.1 timeout uses -t. Give the client only the nested socket
# and a C locale. Omit inherited debug, display and logging variables.
{
    if /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C XDG_RUNTIME_DIR=/tmp \
        WAYLAND_DISPLAY=wayland-0 /usr/bin/timeout -t 4 \
        /usr/bin/LayerManagerControl get scene </dev/null; then
        printf '\nGR86_QUERY_OK\n'
    else
        printf '\nGR86_QUERY_FAILED\n'
    fi
} 2>/dev/null | /usr/bin/awk '
function geometry(s) {
    if (s == "x=1600, y=480") return "1600x480"
    if (s == "x=800, y=480") return "800x480"
    if (s == "x=480, y=272") return "480x272"
    if (s == "x=3, y=3") return "3x3"
    return "other"
}
function connector(s) {
    if (s == "wlparent") return "wlparent"
    if (s == "transmitter-172.16.21.2:65005-1") return "transmitter"
    if (s == "HDMI-A-1") return "HDMI-A-1"
    if (s == "HDMI-A-2") return "HDMI-A-2"
    return "other"
}
function report(label) {
    if (!(label in recorded)) {
        recorded[label]=1
        rows[++count]=label
    }
}
BEGIN { screen=-1 }
{
    sub(/^[ \t]+/, "")
    sub(/[ \t\r]+$/, "")
    if ($0 == "GR86_QUERY_OK") { ok=1; next }
    if ($0 == "GR86_QUERY_FAILED") { ok=0; next }
    if ($1 == "screen") {
        screen=-1
        layer=0
        kind=""
        for (i=0; i<=2; i++) {
            if ($0 == "screen " i " (0x" i ")") {
                screen=i
                kind="screen"
                prefix="screen=" i
                report(prefix)
            }
        }
        next
    }
    if (screen < 0) next
    if ($1 == "layer") {
        # ViewManager places AIR on layer 3 and the touch copy on 30.
        # An unrecognized parent must clear the previous layer association.
        layer=0
        if ($0 == "layer 3 (0x3)") layer=3
        if ($0 == "layer 30 (0x1e)") layer=30
        kind=""
        if (layer) {
            kind="layer"
            prefix="screen=" screen " layer=" layer
            report(prefix)
        }
        next
    }
    if ($1 == "surface") {
        kind=""
        if ($0 == "surface 4097 (0x1001)" || $0 == "surface 9999 (0x270f)") {
            kind="surface"
            relation=layer ? " layer=" layer : ""
            surface=$2 == "4097" ? " surface=4097" : " surface=9999"
            prefix="screen=" screen relation surface
            report(prefix)
        }
        next
    }
    if (kind == "screen" && sub(/^- connector name:[ \t]+/, "")) {
        report(prefix " connector=" connector($0))
    } else if (kind == "screen" && sub(/^- resolution:[ \t]+/, "")) {
        report(prefix " mode=" geometry($0))
    } else if (kind == "surface" && sub(/^- original size:[ \t]+/, "")) {
        report(prefix " size=" geometry($0))
    } else if ((kind == "layer" || kind == "surface") &&
               /^- visibility:[ \t]+[01]$/) {
        value=$3 == "1" ? " visible=1" : " visible=0"
        report(prefix value)
    }
}
END {
    if (!ok) { print "GR86_SCENE status=query_failed"; exit 1 }
    if (!count) { print "GR86_SCENE status=no_known_screen"; exit 1 }
    for (i=1; i<=count; i++) print "GR86_SCENE " rows[i]
    print "GR86_SCENE status=ok"
}
'
