#!/bin/sh
# Emulator-only replacement for the Intel hardware step in A14
# /scripts/graphics-setup.sh. The firmware image and its script are untouched.
# This version is meter-only: the SDK WFD helper exposes port ID 2, not CID 1.
set -eu
module_dir=/dev/shmem/loaderfat/vmware
config=$module_dir/graphics-display2.conf
test -r "$config"
test -r "$module_dir/libHwWFDvmware.so"
test -x "$module_dir/gpu_drv"

GRAPHICS_ROOT="$module_dir" \
GRAPHICS_CONF=graphics-display2.conf \
PATH="$module_dir:/sbin:/bin:/usr/sbin:/usr/bin" \
LD_LIBRARY_PATH="$module_dir:/lib:/usr/lib:/lib/dll:/lib/dll/pci:/base/usr/lib" \
on -C1 /sbin/screen -c "$config" &

waitfor /dev/screen/input
waitfor /dev/screen/requests
test -e /dev/screen/input
test -e /dev/screen/requests
touch /dev/shmem/platform/screen_initialized
echo 'GR86_VMWARE_REAL_SCREEN_ENDPOINTS_READY'
