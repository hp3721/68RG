#!/bin/sh
# Sourced by gr86-state-snapshot.sh. Endpoint counts cannot identify a
# process or its peer. Existence checks only for the two board requirements.
(
    export LC_ALL=C
    case "${uptime_seconds-}" in ''|*[!0-9]*|????????????*) exit 0 ;; esac
    test -n "${out-}" || exit 0
    hydra=0 ptap=0
    test -d /sys/module/hydra_core && hydra=1
    test -c /dev/ptap && ptap=1

    # Linux prints the leading NUL of the abstract control name as @.
    # Exclude pathname suffixes, other types, and merely bound sockets.
    unix_counts=$(/usr/bin/awk '
        NR == 1 {
            header = ($1=="Num" && $4=="Flags" && $5=="Type" &&
                      $6=="St" && $7=="Inode" && $8=="Path")
            next
        }
        NF != 8 || $5 != "0001" || substr($0,length($0)-length($8)+1) != $8 { next }
        $8 != "/tmp/AAAM_plugin_sock" && $8 != "@/tmp/Socket_CarPlaylib" { next }
        {
            listening = ($4=="00010000" && $6=="01")
            if ($8=="/tmp/AAAM_plugin_sock") {
                if (listening) aaam++
                next
            }
            # A pending stream has no accepted file. Require SS_CONNECTED,
            # its own nonzero inode and one listener at the same name.
            if (listening) {
                control++
                listener=$7
            } else if ($4=="00000000" && $6=="03") {
                if ($7 !~ /^[1-9][0-9]*$/ || ($7 in connected)) ambiguous=1
                connected[$7]=1
                count++
            }
        }
        END {
            if (!header) exit 1
            known = (control==1 && listener ~ /^[1-9][0-9]*$/ &&
                     !(listener in connected) && !ambiguous)
            printf "aaam_listen=%d control_listen=%d control_accepted=%s", aaam, control,
                   known ? sprintf("%d",count) : "unknown"
        }
    ' /proc/net/unix) || unix_counts='aaam_listen=unknown control_listen=unknown control_accepted=unknown'

    # One pass per table. Count local event/screen listens and timing binds
    # on any interface. Only the older TCP 7000 check is interface-specific.
    # These observations do not prove ownership or IPv4 reachability over v6.
    phone_port_counts() {
        /usr/bin/awk -v family="$1" -v proto="$2" '
            NR == 1 {
                header = ($1=="sl" && $2=="local_address" && $4=="st")
                next
            }
            NF >= 10 {
                local_addr=toupper($2)
                if (length(local_addr)!=(family==4 ? 13 : 37) ||
                    local_addr !~ /^[0-9A-F]+:[0-9A-F][0-9A-F][0-9A-F][0-9A-F]$/) next
                port=substr(local_addr,length(local_addr)-3)
                if (proto=="udp") {
                    # UDP 6020 may be unconnected (07) or connected (01).
                    if (port=="1784" && ($4=="07" || $4=="01")) timing++
                    next
                }
                if (toupper($4)!="0A") next
                if (port=="1389") event_count++   # TCP 5001
                if (port=="178E") screen++        # TCP 6030
                if (family==4 && (local_addr=="00000000:1B58" ||
                                 local_addr=="010200C0:1B58")) count++
                if (family==6 && (local_addr=="00000000000000000000000000000000:1B58" ||
                                 local_addr=="0000000000000000FFFF0000010200C0:1B58")) count++
            }
            END {
                if (!header) exit 1
                if (proto=="udp") printf "%d", timing
                else printf "%d %d %d", count, event_count, screen
            }
        ' "$3"
    }
    tcp4=$(phone_port_counts 4 tcp /proc/net/tcp) || tcp4='unknown unknown unknown'
    tcp6=$(phone_port_counts 6 tcp /proc/net/tcp6) || tcp6='unknown unknown unknown'
    # Each TCP result contains exactly three decimal counts or unknowns.
    IFS=' '
    set -- $tcp4 $tcp6
    printf 'GR86_PHONE_SERVICES t=%s hydra=%d ptap=%d %s tcp7000_v4=%s tcp7000_v6=%s owner=unknown client=unknown\n' \
        "$uptime_seconds" "$hydra" "$ptap" "$unix_counts" "$1" "$4" >> "$out"
    udp4=$(phone_port_counts 4 udp /proc/net/udp) || udp4=unknown
    udp6=$(phone_port_counts 6 udp /proc/net/udp6) || udp6=unknown
    printf 'GR86_PROJECTION_PORTS t=%s tcp5001_v4=%s tcp5001_v6=%s tcp6030_v4=%s tcp6030_v6=%s udp6020_v4=%s udp6020_v6=%s\n' \
        "$uptime_seconds" "$2" "$5" "$3" "$6" "$udp4" "$udp6" >> "$out"
) >/dev/null 2>&1 || :
