#!/bin/sh
# Emulator-only read-only path observer for stock A14 PFS/SLM boot gates.
# It never writes marker files, queries SLM, or changes service order.
echo GR86_PFS_OBSERVER_ARMED

waitfor /dev/shmem/platform/netsvc_started 180
if [ ! -e /dev/shmem/platform/netsvc_started ]; then
    echo GR86_PFS_OBSERVER_NETSVC_NOT_SAMPLED
    exit 0
fi
echo GR86_PFS_OBSERVER_NETSVC_OBSERVED

waitfor /dev/slm 180
if [ ! -e /dev/slm ]; then
    echo GR86_PFS_OBSERVER_SLM_NOT_SAMPLED
    exit 0
fi
echo GR86_PFS_OBSERVER_SLM_OBSERVED

snapshot_paths() {
    label=$1
    echo "GR86_PFS_OBSERVER_${label}_BEGIN"
    for path in /pdm /pfs_backup /pfs_sync_backup \
                /dev/shmem/slm_complete /dev/ser4; do
        if [ -e "$path" ]; then
            echo "GR86_PFS_OBSERVER_${label}_PRESENT=$path"
            ls -ld "$path"
        else
            echo "GR86_PFS_OBSERVER_${label}_ABSENT=$path"
        fi
    done
    echo "GR86_PFS_OBSERVER_${label}_END"
}

snapshot_paths SLM_ENDPOINT

# Events run in separate diagnostic subshells. None gates the stock path or
# the final sample; each wait has its own 90-second bound.
(
    waitfor /dev/ser4 90
    if [ -c /dev/ser4 ]; then
        snapshot_paths SER4_EVENT
    else
        echo GR86_PFS_OBSERVER_SER4_EVENT_NOT_SAMPLED
    fi
) &
(
    waitfor /dev/shmem/slm_complete 90
    if [ -e /dev/shmem/slm_complete ]; then
        snapshot_paths SLM_COMPLETE_EVENT
    else
        echo GR86_PFS_OBSERVER_SLM_COMPLETE_EVENT_NOT_SAMPLED
    fi
) &

# Timer is only a diagnostic checkpoint. It is not a boot delay or retry.
sleep 80
snapshot_paths FINAL_80S_AFTER_SLM
exit 0
