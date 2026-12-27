#!/bin/sh
# Read-only holder inventory; scratch only in private /run directory.
set -eu
[ "$#" -gt 0 ] || exit 0
targets="$*"
scratch=$(mktemp -d /run/gr86-holder-check.XXXXXXXX)
trap 'rm -f "$scratch/maps"; rmdir "$scratch"' EXIT
for proc in /proc/[0-9]*; do
    [ -d "$proc" ] || continue
    if ! cat "$proc/maps" >"$scratch/maps"; then
        [ ! -d "$proc" ] && continue
        echo "Cannot inspect maps: $proc" >&2
        exit 2
    fi
    if ! awk -v paths="$targets" '
        BEGIN {
            n = split(paths, a, " ")
            for (i = 1; i <= n; i++) wanted[a[i]] = 1
        }
        $6 in wanted { print "Live mapping: " $6; found = 1 }
        END { exit found ? 2 : 0 }' "$scratch/maps"; then
        exit 2
    fi
    for ref in "$proc/exe" "$proc"/fd/*; do
        [ -L "$ref" ] || continue
        if ! resolved=$(readlink "$ref"); then
            [ ! -L "$ref" ] && continue
            if [ "$ref" = "$proc/exe" ] && [ "$(wc -c <"$scratch/maps")" = 0 ] &&
                awk '$1=="VmSize:"{vm=1}END{exit vm?1:0}' "$proc/status"; then
                statline=$(cat "$proc/stat")
                statrest=${statline##*) }
                flags=$(printf '%s\n' "$statrest" | awk '{print $7}')
                case "$flags" in '' | *[!0-9]*) exit 2 ;; esac
                [ "$((flags & 2097152))" -ne 0 ] && continue
            fi
            echo "Cannot inspect reference: $ref" >&2
            exit 2
        fi
        case " $targets " in *" ${resolved% (deleted)} "*)
            echo "Live reference: $resolved" >&2
            exit 2
            ;;
        esac
    done
done
