#!/bin/sh
# Emulator-only, read-only stock LPDM/SLM-complete process observer.
# It never creates markers or changes stock service order.
echo GR86_LPDM_OBSERVER_ARMED
set -f
waitfor /dev/shmem/platform/netsvc_started 180
if [ ! -e /dev/shmem/platform/netsvc_started ]; then
    echo GR86_LPDM_OBSERVER_NETSVC_NOT_SAMPLED
    exit 0
fi
waitfor /dev/slm 180
if [ ! -e /dev/slm ]; then
    echo GR86_LPDM_OBSERVER_SLM_NOT_SAMPLED
    exit 0
fi
echo GR86_LPDM_OBSERVER_SLM_OBSERVED

path_sample() {
    path_label=$1
    echo "GR86_LPDM_OBSERVER_${path_label}_PATHS_BEGIN"
    for path in /pdm /pfs_backup /pfs_sync_backup \
                /dev/shmem/slm_complete /dev/ser4; do
        if [ -e "$path" ]; then
            echo "GR86_LPDM_OBSERVER_${path_label}_PRESENT=$path"
            ls -ld "$path"
        else
            echo "GR86_LPDM_OBSERVER_${path_label}_ABSENT=$path"
        fi
    done
    echo "GR86_LPDM_OBSERVER_${path_label}_PATHS_END"
}

# Give each diagnostic pidin process eight seconds. The watchdog targets
# only pidin, never the stock service or SLM. Raw pidin output stays in a
# temporary guest file and is reduced to numeric PID/row counts before print.
bounded_pidin() {
    capture_label=$1
    shift
    output="/dev/shmem/platform/gr86_lpdm_${capture_label}_$$.tmp"
    timed="/dev/shmem/platform/gr86_lpdm_${capture_label}_$$.timeout"
    rm -f "$output" "$timed"
    pidin "$@" > "$output" 2>&1 &
    probe_pid=$!
    (
        sleep 8
        if kill -0 "$probe_pid" 2>/dev/null; then
            echo 1 > "$timed"
            kill -9 "$probe_pid" 2>/dev/null
        fi
    ) &
    watchdog_pid=$!
    wait "$probe_pid" 2>/dev/null
    probe_rc=$?
    kill "$watchdog_pid" 2>/dev/null || true
    wait "$watchdog_pid" 2>/dev/null || true
    if [ -e "$timed" ]; then
        echo "GR86_LPDM_OBSERVER_${capture_label}_PIDIN_TIMEOUT=1"
        rm -f "$output" "$timed"
        return 1
    fi
    echo "GR86_LPDM_OBSERVER_${capture_label}_PIDIN_RC=$probe_rc"
    if [ "$probe_rc" -ne 0 ]; then
        rm -f "$output" "$timed"
        return 1
    fi
    return 0
}

process_sample() {
    sample_label=$1
    path_sample "$sample_label"
    echo "GR86_LPDM_OBSERVER_${sample_label}_LPDM_BEGIN"
    if bounded_pidin "${sample_label}_LPDM" -p LPDM threads; then
        rows=0
        last_pid=
        while read -r pid tid remainder; do
            case "$pid" in
                ''|*[!0-9]*) ;;
                *) rows=$((rows + 1))
                   if [ "$pid" != "$last_pid" ]; then
                       echo "GR86_LPDM_OBSERVER_${sample_label}_LPDM_PID_$pid"
                       last_pid=$pid
                   fi ;;
            esac
        done < "$output"
        echo "GR86_LPDM_OBSERVER_${sample_label}_LPDM_ROWS=$rows"
    fi
    rm -f "$output" "$timed"
    echo "GR86_LPDM_OBSERVER_${sample_label}_LPDM_END"

    echo "GR86_LPDM_OBSERVER_${sample_label}_SCRIPT_BEGIN"
    if bounded_pidin "${sample_label}_SCRIPT" -p sh ar; then
        rows=0
        while IFS= read -r line; do
            case "$line" in
                *qnx_slm_complete.sh*)
                    set -- $line
                    case "$1" in
                        ''|*[!0-9]*) ;;
                        *) rows=$((rows + 1))
                           if [ "$rows" -le 4 ]; then
                               echo "GR86_LPDM_OBSERVER_${sample_label}_SCRIPT_PID_$1"
                           fi ;;
                    esac ;;
            esac
        done < "$output"
        echo "GR86_LPDM_OBSERVER_${sample_label}_SCRIPT_ROWS=$rows"
    fi
    rm -f "$output" "$timed"
    echo "GR86_LPDM_OBSERVER_${sample_label}_SCRIPT_END"
}

path_sample SLM_ENDPOINT

# Independent timers keep the later observation available even if an earlier
# diagnostic pidin does not return. These are sampling times, not boot gates.
(
    sleep 10
    process_sample AFTER_10S
) &
(
    sleep 30
    process_sample AFTER_30S
) &
sleep 80
process_sample AFTER_80S
exit 0
