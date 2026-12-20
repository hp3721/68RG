#!/usr/bin/env bash
# Runs only in the owner's local QNX 7.0 build container, with /out as the
# only writable host mount. Only the requested board drivers are staged.
set -eo pipefail
source /opt/qnx700/qnxsdp-env.sh >/dev/null
set -u
cd /tmp
export TMPDIR=/tmp
while read -r name; do
    mkdir -p /out/sdk/"$(dirname "$name")"
    cp -L "$QNX_TARGET/x86_64/$name" "/out/sdk/$name"
done < /out/sdk.files
cp /src/stock_boot_adapter/*.c /src/stock_boot_adapter/*.h /src/stock_boot_adapter/psm_board.cpp .
cp /src/qnx_screen_display_inventory.c /src/qnx_meter_egl2_probe.c /out/psm_stock.inc .
opts=(-Vgcc_ntox86_64 -Wall -Wextra -Werror -O2)
function board_shared {
    name="$1"
    shift
    qcc "${opts[@]}" -shared -fPIC -o "/out/$name" "$@"
}
board_shared libgr86-cid-panel.so cid_panel.c
board_shared libgr86-bus-wait.so bus_wait.c
board_shared libgr86-windowrouter-spawn-probe.so windowrouter_spawn_probe.c router_status.c
board_shared libgr86-pbm-delivery.so pbm_delivery.c
board_shared libgr86-sc-observe.so sc_observe.c
board_shared libgr86-canmid-observe.so canmid_observe.c
if [[ -f /out/qemu-tg1cmm ]]; then
    board_shared libgr86-stc-observe.so -DGR86_QEMU_TG1CMM_MODEL=1 stc_observe.c
else
    board_shared libgr86-stc-observe.so stc_observe.c
fi
board_shared libPBM_Manifest.so.1 -DGR86_NATIVE_NAMES=1 -Wl,-soname,libPBM_Manifest.so.1 pbm_vmware.c
q++ -Vgcc_ntox86_64_cxx -std=c++14 -Wall -Wextra -Werror -O2 -shared -fPIC \
    -Wl,-soname,libPSM_Manifest.so.1 -o /out/libPSM_Manifest.so.1 psm_board.cpp
qcc "${opts[@]}" -DGR86_ENABLE_ROUTER_STATUS=1 -DGR86_ENABLE_BUS_WAIT=1 -DGR86_NATIVE_NAMES=1 \
    -o /out/boot-events boot_events.c
opts=(-Vgcc_ntox86_64 -Wall -Wextra -Werror -O0)
qcc "${opts[@]}" -o /out/gr86-mid-spawn-probe qnx_mid_spawn_probe.c
qcc "${opts[@]}" -o /out/gr86-router-pps-state-probe router_pps_state_probe.c
qcc "${opts[@]}" -o /out/qnx_screen_display_inventory qnx_screen_display_inventory.c -lscreen
board_shared libgr86-busproxy-socket-probe.so busproxy_socket_probe.c
board_shared libgr86-mid-early-egl-trace.so qnx_mid_early_egl_trace.c
cp qnx_meter_egl2_probe.c mid_window_probe.c
board_shared libgr86-meter-egl2-probe.so -DGR86_TRACE_WINDOW_BUFFER_PROPERTIES=1 mid_window_probe.c -lscreen -lEGL -lGLESv2
cp /out/proxy_cid.c proxy_shadow.c
qcc -I/wf -Vgcc_ntox86_64 -Wall -Wextra -Werror -O0 -shared -fPIC \
    -o /out/libgr86_dual_wfd_screen_proxy.so proxy_shadow.c
