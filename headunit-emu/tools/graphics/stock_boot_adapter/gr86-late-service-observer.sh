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

# Diagnostic sample after the stock services have had another 120 seconds.
# The timer never gates or changes their startup.
sleep 120
echo GR86_LATE_OBSERVER_LATE_SAMPLE_AFTER_SLM_120S
echo GR86_LATE_OBSERVER_LATE_DEVICE_METADATA_BEGIN
ls -ld /dev/ser2 /dev/ser4 /dev/slm /dev/shmem/exfm_shm_001
echo GR86_LATE_OBSERVER_LATE_DEVICE_METADATA_END
slm_query /dev/slm LATE_GENERAL_ACTIVE active &
late_query_pid=$!
(
    sleep 12
    if kill -0 "$late_query_pid" 2>/dev/null; then
        echo GR86_LATE_OBSERVER_LATE_GENERAL_ACTIVE_PENDING_AFTER_12S
    fi
) 2>&1 &
exit 0
