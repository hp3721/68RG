#!/bin/sh
# Sourced by gr86-state-snapshot.sh. No connection attempts, socket reads or
# device opens. The broker and player counts cannot establish a peer relation.
(
    export LC_ALL=C
    case "${uptime_seconds-}" in ''|*[!0-9]*|????????????*) exit 0 ;; esac
    test -n "${out-}" || exit 0
    set +f

    # Read only these manager properties. A14 runs both binaries directly.
    # Keep the numeric lookup private. A missing unit is not an inactive unit.
    unit_process() (
        set -f
        data=$(/bin/systemctl show "$1" -p LoadState -p ActiveState -p SubState -p MainPID --no-pager) || exit 1
        IFS='
'
        load= active= sub= pid=
        for field in $data; do
            case "$field" in
                LoadState=*) test -z "$load" || exit 1; load=${field#*=} ;;
                ActiveState=*) test -z "$active" || exit 1; active=${field#*=} ;;
                SubState=*) test -z "$sub" || exit 1; sub=${field#*=} ;;
                MainPID=*) test -z "$pid" || exit 1; pid=${field#*=} ;;
                *) exit 1 ;;
            esac
        done
        test "$load" = loaded || exit 1
        case "$active/$sub/$pid" in
            inactive/dead/0|failed/failed/0) printf '0'; exit 0 ;;
            active/running/*) ;;
            *) exit 1 ;;
        esac
        case "$pid" in ''|0*|*[!0-9]*|??????????*) exit 1 ;; esac
        test "/proc/$pid/exe" -ef "$2" || exit 1
        printf '%s' "$pid"
    )
    broker=$(unit_process iap2_service.service /bin/iap2_service) || broker=unknown
    player=$(unit_process ipod-player.service /bin/iPodPlayerCore.out) || player=unknown

    root=unknown
    usb=/sys/bus/usb/devices
    if test -r "$usb" && test -x "$usb"; then
        root=0
        for node in "$usb"/usb[0-9]*; do
            case "${node##*/usb}" in ''|*[!0-9]*) continue ;; esac
            if IFS= read -r class < "$node/bDeviceClass" && test "$class" = 09; then
                root=1
                break
            fi
            root=unknown
        done
    fi

    # Collect socket metadata only for the verified player. Use one stat
    # invocation, and discard an incomplete or excessively large inventory.
    player_sockets() (
        case "$player" in 0|unknown) exit 1 ;; esac
        set --
        dir=/proc/$player/fd
        test -r "$dir" && test -x "$dir" || exit 1
        for fd in "$dir"/[0-9]*; do
            test -e "$fd" || exit 1
            test -S "$fd" || continue
            test "$#" -lt 256 || exit 1
            set -- "$@" "$fd"
        done
        if test "$#" -eq 0; then printf 'empty'; else /bin/stat -L -c '%i' "$@"; fi
    )
    held=$(player_sockets) || held=unknown
    counts=$(/usr/bin/awk -v held="$held" '
        BEGIN {
            if (held=="unknown") bad_fd=1
            else if (held!="empty") {
                n=split(held, ids, "\n")
                for (i=1; i<=n; i++) {
                    if (ids[i] !~ /^[1-9][0-9]*$/) bad_fd=1
                    owned["i" ids[i]]=1
                }
            }
        }
        NR==1 {
            valid=($1=="Num" && $4=="Flags" && $5=="Type" &&
                   $6=="St" && $7=="Inode" && $8=="Path")
            next
        }
        $5=="0005" {
            id="i" $7
            established=($4=="00000000" && $6=="03")
            if (id in owned) {
                if (id in seen) bad_fd=1
                seen[id]=1
                if (established) player_count++
            }
            if (NF!=8 || substr($0,length($0)-length($8)+1)!=$8) next
            listening=($4=="00010000" && $6=="01")
            # This local receiver endpoint alone cannot prove a session.
            if ($8=="/tmp/iAP2_Over_CarPlay") {
                if (listening && $7 ~ /^[1-9][0-9]*$/ && !(id in over_seen)) {
                    over_seen[id]=1
                    over++
                }
                next
            }
            if ($8!="/tmp/iAP2_Server") next
            if (listening) {
                listeners++
                listener=id
                if ($7 !~ /^[1-9][0-9]*$/) ambiguous=1
            } else if (established) {
                if ($7 !~ /^[1-9][0-9]*$/ || (id in child)) ambiguous=1
                child[id]=1
                accepted++
            }
        }
        END {
            if (!valid) exit 1
            known=(listeners==1 && !(listener in child) && !ambiguous)
            printf "%d %s %s %d", listeners, known ? sprintf("%d",accepted) : "unknown",
                   bad_fd ? "unknown" : sprintf("%d",player_count), over
        }
    ' /proc/net/unix) || counts='unknown unknown unknown unknown'
    IFS=' '
    set -- $counts
    test "$#" -eq 4 || set -- unknown unknown unknown unknown
    running() {
        case "$1" in
            unknown|0) printf '%s' "$1" ;;
            *) if test "/proc/$1/exe" -ef "$2"; then printf '1'; else printf 'unknown'; fi ;;
        esac
    }
    player_running=$(running "$player" /bin/iPodPlayerCore.out)
    connected=$3
    test "$player_running" = 1 || connected=unknown
    printf 'GR86_PLAYER_STATUS t=%s broker_running=%s player_running=%s usb_root=%s broker_listen=%s broker_accepted=%s player_seqpacket=%s over_listen=%s player_registered=unknown\n' \
        "$uptime_seconds" "$(running "$broker" /bin/iap2_service)" "$player_running" \
        "$root" "$1" "$2" "$connected" "$4" >> "$out"
) >/dev/null 2>&1 || :
