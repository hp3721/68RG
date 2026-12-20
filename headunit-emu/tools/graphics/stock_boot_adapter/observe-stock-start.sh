#!/bin/sh
# The parent starts this in the background. Neither observer gates boot.
tool=/dev/shmem/loaderfat/adapter/boot-events
"$tool" controller &
"$tool" paths &
if test -f /dev/shmem/loaderfat/adapter/observe-home-dlt; then
    # Consume the stock loopback log stream only on diagnostic boots.
    # Never pass raw records to the serial console, even on a pipe error.
    (
        waitfor /tmp/dlt 180
        if test -e /tmp/dlt; then
            # The stock script starts the daemon after SLM. Creation of
            # the FIFO can precede TCP listen. Only retry an empty capture.
            for attempt in 1 2 3 4 5 6; do
                /usr/local/base/usr/bin/dlt-receive -a 127.0.0.1 2>/dev/null |
                    "$tool" home-dlt
                test "$?" -eq 3 || break
                sleep 1
            done
        else
            echo GR86_HOME_DLT=unknown
        fi
    ) &
fi
waitfor /dev/shmem/slogger2 120
if [ -d /dev/shmem/slogger2 ]; then
    slog2info -w -f 2>/dev/null | "$tool" events
else
    echo GR86_TRACE_SLOGGER_NOT_SAMPLED
fi
