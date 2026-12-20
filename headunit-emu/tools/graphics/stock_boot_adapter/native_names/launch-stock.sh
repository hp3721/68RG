#!/bin/sh
# Install under the exact A14 basename in the private adapter directory.
# Both the command name and its arguments belong to the real service.
service=${0##*/}
adapter=/dev/shmem/loaderfat/adapter
base=/usr/local/base/usr/bin
probe=
case "$service" in
    bus_proxy)
        if test "$#" -eq 10 &&
           test "$1" = '-n' && test "$2" = 'vp0' &&
           test "$3" = '-d' && test "$4" = 'dlt' &&
           test "$5" = '-b' && test "$6" = '0' &&
           test "$7" = '-a' && test "$8" = '172.16.21.3' &&
           test "$9" = '-r' && test "${10}" = '128'; then
            echo GR86_BUSPROXY_NATIVE_VP0=attempt >> /dev/shmem/platform/gr86_network_adapter.log
            if test -f "$adapter/libgr86-bus-wait.so"; then
                probe=libgr86-bus-wait.so
            elif ! test -f "$adapter/lean-bus"; then
                probe=libgr86-busproxy-socket-probe.so
            fi
        fi
        ;;
    CANMID_UART)     test "$#" -ne 0 || probe=libgr86-canmid-observe.so ;;
    SlaveController) test "$#" -ne 0 || probe=libgr86-sc-observe.so ;;
    stc)             test "$#" -ne 0 || probe=libgr86-stc-observe.so ;;
    windowrouter)    test "$#" -ne 0 || probe=libgr86-windowrouter-spawn-probe.so ;;
    *) echo GR86_NATIVE_EXEC=unsupported >&2; exit 126 ;;
esac

# This script has its own shell. Never search the inherited adapter PATH
# again, including on a missing binary. Keep ordinary A14 tools available.
PATH="$base:/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin:/proc/boot"
export PATH
if ! test -f "$base/$service" || ! test -x "$base/$service"; then
    echo "GR86_NATIVE_EXEC=$service-missing" >&2
    exit 126
fi
if test -n "$probe"; then
    if test -r "$adapter/$probe"; then
        LD_PRELOAD="$adapter/$probe"
        export LD_PRELOAD
    else
        echo "GR86_NATIVE_PROBE=$service-missing" >&2
    fi
fi
exec "$service" "$@"
