#!/bin/sh
# Emulator-only hardware graphics substitution in the stock A14 boot order.
# The unchanged A14 Screen sees the copied QNX7 VMware WFD two-port proxy.
set -eu
module_dir=/dev/shmem/loaderfat/vmware
config=$module_dir/graphics-dual.conf
test -r "$config"
test -r "$module_dir/libHwWFDvmware.so"
test -r "$module_dir/libHwWFDvmware-meter.so"
test -r "$module_dir/libgr86_dual_wfd_screen_proxy.so"
test -x "$module_dir/gpu_drv"

GRAPHICS_ROOT="$module_dir" \
GRAPHICS_CONF=graphics-dual.conf \
PATH="$module_dir:/sbin:/bin:/usr/sbin:/usr/bin" \
LD_LIBRARY_PATH="$module_dir:/lib:/usr/lib:/lib/dll:/lib/dll/pci:/base/usr/lib" \
GR86_DUAL_WFD_LOG=/dev/shmem/platform/gr86_dual_wfd.log \
LD_PRELOAD="$module_dir/libgr86_dual_wfd_screen_proxy.so" \
on -C1 /sbin/screen -c "$config" &

waitfor /dev/screen/input 25
waitfor /dev/screen/requests 5
test -e /dev/screen/input
test -e /dev/screen/requests
pidin -p screen threads > /dev/shmem/platform/gr86_dual_screen_pidin.log
grep screen /dev/shmem/platform/gr86_dual_screen_pidin.log
touch /dev/shmem/platform/screen_initialized
echo 'GR86_VMWARE_REAL_SCREEN_ENDPOINTS_READY'
