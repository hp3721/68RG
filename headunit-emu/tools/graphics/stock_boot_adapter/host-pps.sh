#!/bin/sh
# The A14 HV startup image launches this namespace after pipe. The FHI
# image has the same PPS binary but no HV namespace. Leave /pps and the
# existing FHI logger alone, including when the namespace already exists.
PATH=/usr/sbin:/sbin:/bin:/usr/bin:/proc/boot
export PATH
if [ -e /hvslogif ]; then
    echo GR86_HOST_PPS=existing
    exit 0
fi
if ! test -x /usr/sbin/pps; then
    echo GR86_HOST_PPS=missing
    exit 1
fi
if pps -m/hvslogif </dev/null && waitfor /hvslogif && test -e /hvslogif; then
    echo GR86_HOST_PPS=mounted
    exit 0
fi
echo GR86_HOST_PPS=unknown
exit 1
