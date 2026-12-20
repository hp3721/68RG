# Read-only observations of the private guest. Never open the UART or PTAP,
# issue a device request, toggle a GPIO, or log a descriptor number or payload.
(
    export LC_ALL=C
    exec >>"$out" 2>/dev/null
    phone_owner() {
        pids=$(/bin/pidof "$1") || pids=
        case "$pids" in
            '') printf 'present=0 device=unknown'; return ;;
            *[!0-9]*|0) printf 'present=1 device=unknown'; return ;;
        esac
        if test ! -r "/proc/$pids/fd" || test ! -x "/proc/$pids/fd"; then
            printf 'present=1 device=unknown'
            return
        fi
        seen=0 held=0
        for fd in /proc/"$pids"/fd/*; do
            dest=$(/usr/bin/readlink "$fd") || continue
            seen=1
            if test "$dest" = "$2"; then held=1; break; fi
        done
        if test "$seen" = 0 || test ! -d "/proc/$pids"; then held=unknown; fi
        printf 'present=1 device=%s' "$held"
    }
    printf 'GR86_TEL_OWNER t=%s role=ldattach %s\n' "$uptime_seconds" "$(phone_owner ldattach /dev/ttyS1)"
    printf 'GR86_TEL_OWNER t=%s role=proc_tel %s\n' "$uptime_seconds" "$(phone_owner proc_tel /dev/ptap)"
    /usr/bin/awk -v t="$uptime_seconds" '
        NF>=2 {seen=1}
        $NF=="19" {have=1; vendor=($1=="n_hci_hydra")}
        END {if (seen) printf "GR86_TEL_LDISC t=%s registered19=%d hydra19=%d\n",t,have,vendor}
    ' /proc/tty/ldiscs
    # ADIT-early-devices.rules specifies the UART node's mode. Do not
    # attempt an open or change ownership if startup did not apply the rule.
    /bin/stat -c '%a %u %G' /dev/ttyS1 | /usr/bin/awk -v t="$uptime_seconds" '
        NF==3 && $1 ~ /^[0-7]+$/ && $2 ~ /^[0-9]+$/ {
            printf "GR86_TEL_NODE t=%s mode=%s root=%d serial=%d\n",t,$1,($2==0),($3=="serial")
        }'
    for role in systemd-udevd systemd-udev-trigger uart_load; do
        state=$(/bin/systemctl is-active "$role.service") || :
        case "$state" in active|activating|inactive|failed|deactivating|reloading) ;; *) state=unknown ;; esac
        printf 'GR86_UNIT t=%s name=%s.service state=%s\n' "$uptime_seconds" "$role" "$state"
    done
    found=0
    test "$(command -v ldattach)" != /usr/sbin/ldattach || found=1
    printf 'GR86_TEL_PATH t=%s observer_can_resolve=%d\n' "$uptime_seconds" "$found"
    hif=/sys/bus/hydra_hif
    if test -d "$hif/devices" && test -r "$hif/devices"; then
        uart_registered=0 requests=0 bound=0
        test ! -d "$hif/drivers/hydra_hif_uart" || uart_registered=1
        for dev in "$hif"/devices/[0-9]*; do
            test -d "$dev" || continue
            requests=$((requests + 1))
            test ! -d "$hif/drivers/hydra_hif_uart/${dev##*/}" || bound=$((bound + 1))
        done
        printf 'GR86_TEL_HIF t=%s uart_registered=%d requests=%d uart_bound=%d\n' \
            "$uptime_seconds" "$uart_registered" "$requests" "$bound"
    else
        printf 'GR86_TEL_HIF t=%s uart_registered=unknown requests=unknown uart_bound=unknown\n' "$uptime_seconds"
    fi
    /usr/bin/awk -v t="$uptime_seconds" '
        $1=="1:" && $2=="uart:16550A" {
            for (i=3;i<=NF;i++) {
                if ($i ~ /^tx:[0-9]+$/) {tx=substr($i,4); have_tx=1}
                if ($i ~ /^rx:[0-9]+$/) {rx=substr($i,4); have_rx=1}
            }
            if (have_tx && have_rx) printf "GR86_TEL_UART t=%s tx=%s rx=%s\n",t,tx,rx
        }' /proc/tty/driver/serial
    if test -d /sys/bus/pci/devices && test -r /sys/bus/pci/devices; then
        uart=0 uart_driver=0 sdio=0 sdio_driver=0 hosts=0 claimed=0
        # These are the two roles explicitly assigned in the A14 QVM file.
        for dev in /sys/bus/pci/devices/*; do
            if test -r "$dev/class" && read -r cls <"$dev/class"; then
                case "$cls" in
                  0x0805??)
                    hosts=$((hosts + 1))
                    if test -d "/sys/bus/pci/drivers/slot_shc/${dev##*/}"; then
                        claimed=$((claimed + 1))
                    fi ;;
                esac
            fi
            test -r "$dev/vendor" && test -r "$dev/device" || continue
            read -r vendor <"$dev/vendor" || continue
            test "$vendor" = 0x8086 || continue
            read -r device <"$dev/device" || continue
            case "$device" in
              0x5abe) uart=1; test ! -d "$dev/driver" || uart_driver=1 ;;
              0x5ad0) sdio=1; test ! -d "$dev/driver" || sdio_driver=1 ;;
            esac
        done
        printf 'GR86_TEL_PCI t=%s uart=%d uart_bound=%d sdio=%d sdio_bound=%d\n' \
            "$uptime_seconds" "$uart" "$uart_driver" "$sdio" "$sdio_driver"
        registered=0 event_node=0
        test ! -d /sys/bus/pci/drivers/slot_shc || registered=1
        for node in /proc/driver/slot[0-9]*_event_log; do test ! -e "$node" || event_node=1; done
        printf 'GR86_TEL_SLOT t=%s hosts=%d registered=%d claimed=%d event_node=%d\n' \
            "$uptime_seconds" "$hosts" "$registered" "$claimed" "$event_node"
    fi
    # The vendor SDIO bus is distinct from Linux's regular sdio bus.
    if test -r /sys/bus/sdioemb/devices && test -x /sys/bus/sdioemb/devices; then
        # sdioemb publishes slot.0 for the common area, plus slot.1..7
        # for I/O functions. sdiodrv links do not imply a radio consumer.
        entries=0 common=0 functions=0 claimed=0
        for dev in /sys/bus/sdioemb/devices/*; do
            test -d "$dev" || continue
            entries=$((entries + 1))
            case "${dev##*/}" in
                *.0) common=$((common + 1)) ;;
                *.[1-7]) functions=$((functions + 1)) ;;
            esac
            test ! -d "/sys/bus/sdioemb/drivers/sdiodrv/${dev##*/}" || claimed=$((claimed + 1))
        done
        printf 'GR86_TEL_SDIO_BUS t=%s entries=%d common=%d functions=%d claimed=%d\n' \
            "$uptime_seconds" "$entries" "$common" "$functions" "$claimed"
    else
        printf 'GR86_TEL_SDIO_BUS t=%s entries=unknown common=unknown functions=unknown claimed=unknown\n' "$uptime_seconds"
    fi
    # Only the BT class exposes enable. Check existence and follow the
    # same child's driver link by inode. Report unknown if test lacks -ef.
    hydra=/sys/bus/hydra
    proxy=$hydra/drivers/linux_proxy
    if test -r "$hydra/devices" && test -x "$hydra/devices" &&
       test -x "$hydra/drivers" && test "$hydra" -ef "$hydra"; then
        registered=0 children=0 has_enable=0 bound=0
        test ! -d "$proxy" || registered=1
        for dev in "$hydra"/devices/*; do
            test -d "$dev" || continue
            children=$((children + 1))
            test -e "$dev/enable" || continue
            has_enable=$((has_enable + 1))
            if test "$registered" = 1 && test "$dev/driver" -ef "$proxy"; then
                bound=$((bound + 1))
            fi
        done
        printf 'GR86_TEL_PROXY t=%s registered=%d children=%d has_enable=%d bound=%d\n' \
            "$uptime_seconds" "$registered" "$children" "$has_enable" "$bound"
    else
        printf 'GR86_TEL_PROXY t=%s registered=unknown children=unknown has_enable=unknown bound=unknown\n' "$uptime_seconds"
    fi
    pin434=0 pin447=0
    test ! -e /sys/class/gpio/gpio434/value || pin434=1
    test ! -e /sys/class/gpio/gpio447/value || pin447=1
    printf 'GR86_TEL_GPIO t=%s control434=%d control447=%d\n' "$uptime_seconds" "$pin434" "$pin447"
) || :
