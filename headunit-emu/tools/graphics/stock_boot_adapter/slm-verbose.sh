#!/bin/sh
# Enable fixed SLM observations. On the optional 4-CPU split board only,
# provide the animation services access to the CPUs freed by external Linux.
if test -f /dev/shmem/loaderfat/adapter/animation-cpus &&
   test "$2" = -sfhi-animation-init; then
    exec /dev/shmem/loaderfat/adapter/boot-events animation-cpus /usr/sbin/slm -vvvv "$@"
fi
for arg in "$@"; do
    case "$arg" in
        -sfhi-init|-sfhi-animation-init|-sfhi-uart-init)
            echo "GR86_TRACE_VERBOSE_SLM $arg"
            exec /usr/sbin/slm -vvvv "$@"
            ;;
    esac
done
exec /usr/sbin/slm "$@"
