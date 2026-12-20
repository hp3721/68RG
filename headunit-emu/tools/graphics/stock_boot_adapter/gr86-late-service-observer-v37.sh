#!/bin/sh
# Emulator-only passive observer. Launch before stock guestos/qnxapp startup;
# Inherit the launch shell's captured serial stdout. This guest has no
# /dev/ser1 device even though QEMU captures the shell's serial output.
echo GR86_LATE_OBSERVER_ARMED
waitfor /dev/shmem/platform/netsvc_started 180
if [ ! -e /dev/shmem/platform/netsvc_started ]; then
    echo GR86_LATE_OBSERVER_NETSVC_NOT_SAMPLED
    exit 0
fi
echo GR86_LATE_OBSERVER_NETSVC_OBSERVED

# General SLM is started later than the factory network. Sample service
# processes only after its real endpoint appears.
waitfor /dev/slm 180
if [ ! -e /dev/slm ]; then
    echo GR86_LATE_OBSERVER_SLM_NOT_SAMPLED
    exit 0
fi
echo GR86_LATE_OBSERVER_SLM_OBSERVED

# Query stock SLM state serially. Capture locally and print only the stock
# fhi-init dependency roster, status and numeric PID; no command arguments.
slm_query() {
    endpoint=$1
    label=$2
    verb=$3
    echo "GR86_LATE_OBSERVER_${label}_SLM_BEGIN"
    slm_output=$(/dev/shmem/loaderfat/adapter/slmctl -n "$endpoint" "$verb -v" 2>&1)
    slm_rc=$?
    total=0
    shown=0
    while read -r component binary pid remainder; do
        if [ -n "$component" ]; then total=$((total + 1)); fi
        case "$component" in
            dlt-dir|pps|uart-2|xm_uartbridge|psm|PRCM|PRCM_SYSTEM_REBOOT_CHECKED|SlaveController|stc)
                shown=$((shown + 1))
                if [ "$shown" -le 16 ]; then
                    if [ "$verb" = active ]; then
                        case "$pid" in
                            ''|*[!0-9]*) echo "$component ACTIVE PID_UNKNOWN" ;;
                            *) echo "$component ACTIVE PID_$pid" ;;
                        esac
                    else
                        echo "$component DEAD"
                    fi
                fi ;;
        esac
    done <<EOF
$slm_output
EOF
    echo "GR86_LATE_OBSERVER_${label}_SLM_LINES=$total TARGET_ROWS=$shown"
    echo "GR86_LATE_OBSERVER_${label}_SLM_RC=$slm_rc"
    echo "GR86_LATE_OBSERVER_${label}_SLM_END"
}

echo GR86_LATE_OBSERVER_DEVICE_METADATA_BEGIN
ls -ld /dev/ser2 /dev/ser4 /dev/slm /dev/shmem/exfm_shm_001
echo GR86_LATE_OBSERVER_DEVICE_METADATA_END
slm_query /dev/slm GENERAL_ACTIVE active
slm_query /dev/slm GENERAL_DEAD dead
if [ -e /dev/slm_uart ]; then
    slm_query /dev/slm_uart UART_ACTIVE active
    slm_query /dev/slm_uart UART_DEAD dead
fi

# The stock uart-2 component publishes this character node. Observe its
# appearance, then sample process/socket state before touching /dev/slm.
# All samples are diagnostic and never gate stock boot.
(
    waitfor /dev/ser4 180
    if [ ! -c /dev/ser4 ]; then
        echo GR86_LATE_OBSERVER_SER4_EVENT_NOT_SAMPLED
        exit 0
    fi
    echo GR86_LATE_OBSERVER_SER4_EVENT_OBSERVED
    ls -ld /dev/ser4

    bounded_capture() {
        capture_label=$1
        shift
        capture_file="/dev/shmem/platform/gr86_${capture_label}_$$.tmp"
        timeout_file="/dev/shmem/platform/gr86_${capture_label}_$$.timeout"
        rm -f "$capture_file" "$timeout_file"
        "$@" > "$capture_file" 2>&1 &
        capture_pid=$!
        (
            sleep 8
            if kill -0 "$capture_pid" 2>/dev/null; then
                echo 1 > "$timeout_file"
                kill -9 "$capture_pid" 2>/dev/null
            fi
        ) &
        watchdog_pid=$!
        wait "$capture_pid" 2>/dev/null
        capture_rc=$?
        kill "$watchdog_pid" 2>/dev/null || true
        wait "$watchdog_pid" 2>/dev/null || true
        if [ -e "$timeout_file" ]; then
            echo "GR86_LATE_OBSERVER_${capture_label}_TIMEOUT=1"
            rm -f "$capture_file" "$timeout_file"
            return 1
        fi
        echo "GR86_LATE_OBSERVER_${capture_label}_RC=$capture_rc"
        return 0
    }

    for process_name in psm PRCM xm_uartbridge SlaveController; do
        echo "GR86_LATE_OBSERVER_SER4_${process_name}_PIDIN_BEGIN"
        if bounded_capture "ser4_${process_name}_pidin" pidin -p "$process_name" threads; then
            sample_rows=0
            while read -r pid tid rest; do
                case "$pid" in
                    ''|*[!0-9]*) ;;
                    *) sample_rows=$((sample_rows + 1))
                       if [ "$sample_rows" -le 4 ]; then
                           echo "GR86_LATE_OBSERVER_SER4_${process_name}_PID_$pid"
                       fi ;;
                esac
            done < "$capture_file"
            echo "GR86_LATE_OBSERVER_SER4_${process_name}_ROWS=$sample_rows"
        fi
        rm -f "$capture_file" "$timeout_file"
        echo "GR86_LATE_OBSERVER_SER4_${process_name}_PIDIN_END"
    done

    echo GR86_LATE_OBSERVER_SER4_NETSTAT_BEGIN
    if bounded_capture ser4_netstat netstat -an; then
        port_54534=0
        port_63501=0
        port_63502=0
        while IFS= read -r socket_line; do
            case "$socket_line" in *:54534*) port_54534=1 ;; esac
            case "$socket_line" in *:63501*) port_63501=1 ;; esac
            case "$socket_line" in *:63502*) port_63502=1 ;; esac
        done < "$capture_file"
        echo "GR86_LATE_OBSERVER_SER4_SOCKET_54534=$port_54534"
        echo "GR86_LATE_OBSERVER_SER4_SOCKET_63501=$port_63501"
        echo "GR86_LATE_OBSERVER_SER4_SOCKET_63502=$port_63502"
    fi
    rm -f "$capture_file" "$timeout_file"
    echo GR86_LATE_OBSERVER_SER4_NETSTAT_END

    # The QNX 7.0 SLM calls are last because a busy endpoint can block.
    # A hard watchdog kills only the diagnostic slmctl process, never SLM.
    for verb in active dead; do
        echo "GR86_LATE_OBSERVER_SER4_GENERAL_${verb}_SLM_BEGIN"
        if bounded_capture "ser4_general_${verb}_slm" \
            /dev/shmem/loaderfat/adapter/slmctl -n /dev/slm "$verb -v"; then
            total=0
            shown=0
            while read -r component binary pid remainder; do
                if [ -n "$component" ]; then total=$((total + 1)); fi
                case "$component" in
                    dlt-dir|pps|uart-2|xm_uartbridge|psm|PRCM|PRCM_SYSTEM_REBOOT_CHECKED|SlaveController)
                        shown=$((shown + 1))
                        if [ "$shown" -le 16 ]; then
                            if [ "$verb" = active ]; then
                                case "$pid" in
                                    ''|*[!0-9]*) echo "$component ACTIVE PID_UNKNOWN" ;;
                                    *) echo "$component ACTIVE PID_$pid" ;;
                                esac
                            else
                                echo "$component DEAD"
                            fi
                        fi ;;
                esac
            done < "$capture_file"
            echo "GR86_LATE_OBSERVER_SER4_GENERAL_${verb}_SLM_LINES=$total TARGET_ROWS=$shown"
        fi
        rm -f "$capture_file" "$timeout_file"
        echo "GR86_LATE_OBSERVER_SER4_GENERAL_${verb}_SLM_END"
    done
) &

# Keep the existing 120-second device metadata checkpoint, independent of
# the event observer and its bounded commands.
sleep 120
echo GR86_LATE_OBSERVER_LATE_SAMPLE_AFTER_SLM_120S
echo GR86_LATE_OBSERVER_LATE_DEVICE_METADATA_BEGIN
ls -ld /dev/ser2 /dev/ser4 /dev/slm /dev/shmem/exfm_shm_001
echo GR86_LATE_OBSERVER_LATE_DEVICE_METADATA_END
exit 0
