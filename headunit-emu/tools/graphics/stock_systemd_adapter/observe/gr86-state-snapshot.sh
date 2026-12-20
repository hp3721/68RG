#!/bin/sh
# Observes the original A14 services; never starts or changes them.
set -u
umask 077
read uptime_value _ < /proc/uptime
uptime_seconds=${uptime_value%%.*}
case "$uptime_seconds" in
    ''|*[!0-9]*) exit 1;;
esac
out="/log/gr86-state-$uptime_seconds.txt"
{
    printf 'GR86_STATE_UPTIME_SECONDS=%s\n' "$uptime_seconds"
    printf '\n--- failed units ---\n'
    SYSTEMD_PAGER=cat /bin/systemctl --failed --no-pager || :
    printf '\n--- selected stock units ---\n'
    for unit in early-devices-setup.service gr86-virtual-display.service \
                weston.service adobeair.service ViewManager.service \
                ShortcutService.service modemediator.service prcm.service \
                exfm.service service_manager.service bus_proxy.service \
                dlt.service gr86-dlt-observe.service; do
        printf 'UNIT=%s\n' "$unit"
        printf 'IsActive='
        SYSTEMD_PAGER=cat /bin/systemctl is-active "$unit" 2>/dev/null || :
        SYSTEMD_PAGER=cat /bin/systemctl show "$unit" \
            -p ActiveState -p SubState -p MainPID -p Result \
            -p ExecMainCode -p ExecMainStatus -p ConditionResult -p NRestarts \
            --no-pager || :
        case "$unit" in
            system_setting_service.service|vrh.service|tel.service)
                # A14 uses an RPATH in some clients. Report the provider
                # actually mapped, without storing paths or addresses.
                if test "$unit" = tel.service; then
                    # The service MainPID is the shell, not the renderer.
                    # Reject multiple matches and nonnumeric output below.
                    pid=$(/bin/pidof proc_tel 2>/dev/null) || pid=
                else
                    pid=$(/bin/systemctl show "$unit" -p MainPID --no-pager 2>/dev/null)
                    pid=${pid#MainPID=}
                fi
                case "$pid" in
                    ''|0|*[!0-9]*) printf 'GR86_EGL provider=unknown\n' ;;
                    *) /usr/bin/awk '
                        $NF ~ /^\/opt\/gr86-emulator\/lib\/libEGL\.so(\.|$)/ { localegl=1 }
                        $NF ~ /^\/usr\/lib(64)?\/libEGL\.so(\.|$)/ { factory=1 }
                        END {
                            source=factory ? "factory" : "unknown"
                            if (localegl) source=factory ? "mixed" : "mesa"
                            print "GR86_EGL provider=" source
                        }
                    ' "/proc/$pid/maps" 2>/dev/null || printf 'GR86_EGL provider=unknown\n' ;;
                esac
                ;;
        esac
    done
    printf '\n--- unit chain ---\n'
    SYSTEMD_PAGER=cat /usr/bin/systemd-analyze critical-chain multi-user.target || :
    printf '\n--- Wayland sockets ---\n'
    /bin/ls -l /tmp/gr86-0 /tmp/wayland-0 2>&1 || :
    /bin/grep -E 'gr86-0|wayland-0' /proc/net/unix || :
    printf '\n--- EXFM shared memory metadata ---\n'
    if test -e /dev/shm/exfm_shm_001; then
        printf 'EXFM_SHM_PRESENT=1\n'
        printf 'EXFM_SHM_BYTES='
        stat -c %s /dev/shm/exfm_shm_001 2>/dev/null || printf 'unknown\n'
    else
        printf 'EXFM_SHM_PRESENT=0\n'
    fi
    printf '\n--- selected process IDs ---\n'
    /bin/pidof AIRPlayer weston ViewManager ShortcutService \
        mode_mediator_service prcm exfm || :
} > "$out" 2>&1
if test -s /run/output/frame.ppm; then
    /bin/cp /run/output/frame.ppm "/log/gr86-frame-$uptime_seconds.ppm"
fi
