#!/bin/sh
# A diagnostic-only DLT listener. PID suffix prevents a restart from
# truncating any earlier private capture in the disposable /log volume.
umask 077
exec /usr/bin/dlt-receive -o "/log/gr86-observe.$$.dlt" 127.0.0.1
