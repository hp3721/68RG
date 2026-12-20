#!/bin/sh
# The A14 split emulator has four QNX vCPUs; Linux runs separately.
# Change only the pipe server's inherited CPU eligibility. Always use
# the real QNX utility, preserving every other affinity/priority request.
if test "$#" -eq 3 && test "$1" = -R0x03 && test "$2" = -i && test "$3" = pipe; then
    exec /bin/slay -R0x0f -i pipe
fi
exec /bin/slay "$@"
