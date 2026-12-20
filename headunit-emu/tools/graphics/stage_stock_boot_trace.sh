#!/usr/bin/env bash
# Create a new, checked emulator-only helper. Inputs remain read-only.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
src=tools/graphics/stock_boot_adapter
delivery=0
observe_sc=0
gpu_clients=0
board=0
observe_stc=0
observe_canmid=0
observe_home_dlt=0
animation_cpus=0
observe_bus=0
lean_bus=0
native_names=0
bus_wait=0
pipe_cpus=0
router_status=0
psm_board=0
host_pps=0
cid_format=0
cid_panel=0
for option in "$@"; do
case "$option" in
    --coalesce-pbm) delivery=1; sh -n "$src/PBM" ;;
    --observe-sc) observe_sc=1; sh -n "$src/SlaveController" ;;
    --stock-gpu-launch) gpu_clients=1 ;;
    --vmware-board) board=1; sh -n "$src/PBM" ;;
    --observe-stc) observe_stc=1; sh -n "$src/stc" ;;
    --observe-canmid) observe_canmid=1; sh -n "$src/CANMID_UART" ;;
    --observe-home-dlt) observe_home_dlt=1; observe_bus=1 ;;
    --observe-bus) observe_bus=1 ;;
    --lean-bus) lean_bus=1; sh -n "$src/bus_proxy" ;;
    --animation-cpus) animation_cpus=1 ;;
    --native-names) native_names=1 ;;
    --bus-wait) bus_wait=1 ;;
    --pipe-cpus) pipe_cpus=1; sh -n "$src/slay-pipe-cpus.sh" ;;
    --observe-router) router_status=1 ;;
    --psm-board) psm_board=1; sh -n "$src/psm" ;;
    --host-pps) host_pps=1; sh -n "$src/host-pps.sh" ;;
    --cid-format) cid_format=1 ;;
    --cid-panel) cid_panel=1; sh -n "$src/ButtonPublisherForFHI" ;;
    *) echo 'usage: stage_stock_boot_trace.sh [--coalesce-pbm] [--observe-sc] [--stock-gpu-launch] [--vmware-board] [--observe-stc] [--observe-canmid] [--observe-home-dlt] [--observe-bus] [--lean-bus] [--animation-cpus] [--native-names] [--bus-wait] [--pipe-cpus] [--observe-router] [--psm-board] [--host-pps] [--cid-format]' >&2; exit 2 ;;
esac
done
pbm_args=()
if ((cid_panel && !native_names)); then
    echo 'The panel is available only on the private native-command board.' >&2
    exit 2
fi
if ((psm_board && !native_names)); then
    echo 'The PSM data profile requires the FHI/VMware --native-names board.' >&2
    exit 2
fi
if ((bus_wait && !native_names)); then
    echo 'The BusProxy timing library uses the --native-names launcher.' >&2
    exit 2
fi
if ((native_names)); then
    ((board)) || { echo 'The native command profile requires --vmware-board.' >&2; exit 2; }
    pbm_args+=(--native-names)
    for name in launch-stock.sh gr86-native-vp0.sh io-pkt-v6-hc ifconfig; do
        sh -n "$src/native_names/$name"
    done
fi
if ((board && !gpu_clients)); then
    echo 'The VMware board profile requires --stock-gpu-launch.' >&2
    exit 2
fi
base=tmp/qnx-stockpair-vmvga-helper-v36-slm-observer.img
test -f "$base" && test ! -L "$base"
echo "6aa82fcc43852edcf880b2501ac7ca3fbc8232ab47475b0df780272f03e2cb40  $base" | sha256sum -c --status -
sh -n "$src/observe-stock-start.sh"
sh -n "$src/slm-verbose.sh"
work=$(mktemp -d "$root/tmp/stock-boot-trace.XXXXXXXX")
echo "TRACE_WORK=$work"
sdk_args=()
if ((cid_format)); then
    ((board)) || { echo 'CID format translation requires the VMware board.' >&2; exit 2; }
    python3 -IB "$root/$src/prepare_cid_format.py" "$work"
    test -r "$root/source/repos/OpenWFD/khronos_include/WF/wfd.h"
    sdk_args+=(-v "$root/source/repos/OpenWFD/khronos_include:/wf:ro")
fi
if ((psm_board)); then
    python3 -IB "$root/$src/read_psm_board.py" "$work"
fi
docker run --rm --network none --read-only --tmpfs /tmp:rw,exec --cap-drop ALL \
    --security-opt no-new-privileges -v "$root/$src:/src:ro" -v "$work:/out:rw" \
    -e GR86_DELIVERY="$delivery" -e GR86_OBSERVE_SC="$observe_sc" -e GR86_BOARD="$board" -e GR86_NATIVE_NAMES="$native_names" \
    "${sdk_args[@]}" -e GR86_CID_FORMAT="$cid_format" -e GR86_CID_PANEL="$cid_panel" \
    -e GR86_ROUTER_STATUS="$router_status" -e GR86_PSM_BOARD="$psm_board" \
    -e GR86_BUS_WAIT="$bus_wait" -e GR86_OBSERVE_STC="$observe_stc" -e GR86_OBSERVE_CANMID="$observe_canmid" cerroy/qnx700:1.0 bash -ec '
    source /opt/qnx700/qnxsdp-env.sh >/dev/null
    export TMPDIR=/tmp
    cd /tmp
    if test "$GR86_CID_PANEL" = 1; then
        cp /src/cid_panel.c .
        qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O2 -shared -fPIC -o /out/libgr86-cid-panel.so cid_panel.c
    fi
    if test "$GR86_CID_FORMAT" = 1; then
        cp /out/proxy_shadow.c .
        qcc -I/wf -Vgcc_ntox86_64 -Wall -Wextra -Werror -O0 -shared -fPIC -o libgr86_dual_wfd_screen_proxy.so proxy_shadow.c
        echo "2bc90cb39ee951d948ed56b7bf1e4520ff342e98cbcd52dea04113000b07eef7  libgr86_dual_wfd_screen_proxy.so" | sha256sum -c --status -
        cp /out/proxy_cid.c proxy_shadow.c
        qcc -I/wf -Vgcc_ntox86_64 -Wall -Wextra -Werror -O0 -shared -fPIC -o /out/libgr86_dual_wfd_screen_proxy.so proxy_shadow.c
    fi
    if test "$GR86_PSM_BOARD" = 1; then
        cp /src/psm_board.cpp /out/psm_stock.inc .
        q++ -Vgcc_ntox86_64_cxx -std=c++14 -Wall -Wextra -Werror -O2 -shared -fPIC -Wl,-soname,libPSM_Manifest.so.1 -o /out/libPSM_Manifest.so.1 psm_board.cpp
    fi
    cp /src/boot_events.c /src/sc_observe.h /src/psm_labels.h /src/canmid_observe.h /src/psm_board_observe.h .
    if test "$GR86_BUS_WAIT" = 1; then
        cp /src/bus_wait.c /src/bus_wait.h .
        qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O2 -shared -fPIC -o /out/libgr86-bus-wait.so bus_wait.c
    fi
    if test "$GR86_ROUTER_STATUS" = 1; then
        cp /src/router_status.c /src/router_status.h /src/windowrouter_spawn_probe.c .
        qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O2 -shared -fPIC -o /out/libgr86-windowrouter-spawn-probe.so windowrouter_spawn_probe.c router_status.c
    fi
    qcc -Vgcc_ntox86_64 -DGR86_ENABLE_ROUTER_STATUS="$GR86_ROUTER_STATUS" -DGR86_ENABLE_BUS_WAIT="$GR86_BUS_WAIT" -DGR86_NATIVE_NAMES="$GR86_NATIVE_NAMES" -Wall -Wextra -Werror -O2 -o /out/boot-events boot_events.c
    if test "$GR86_OBSERVE_SC" = 1; then
        cp /src/sc_observe.c .
        qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O2 -shared -fPIC -o /out/libgr86-sc-observe.so sc_observe.c
    fi
    if test "$GR86_OBSERVE_STC" = 1; then
        cp /src/stc_observe.c .
        qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O2 -shared -fPIC -o /out/libgr86-stc-observe.so stc_observe.c
    fi
    if test "$GR86_OBSERVE_CANMID" = 1; then
        cp /src/canmid_observe.c .
        qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O2 -shared -fPIC -o /out/libgr86-canmid-observe.so canmid_observe.c
    fi
    if test "$GR86_BOARD" = 1; then
        cp /src/pbm_vmware.c .
        qcc -Vgcc_ntox86_64 -DGR86_NATIVE_NAMES="$GR86_NATIVE_NAMES" -Wall -Wextra -Werror -O2 -shared -fPIC -Wl,-soname,libPBM_Manifest.so.1 -o /out/libPBM_Manifest.so.1 pbm_vmware.c
    fi
    if test "$GR86_DELIVERY" = 1; then
        cp /src/pbm_delivery.c .
        qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O2 -shared -fPIC -o /out/libgr86-pbm-delivery.so pbm_delivery.c
    fi'
if ((board)); then python3 -IB "$root/$src/check_pbm_board.py" "$work/libPBM_Manifest.so.1" "${pbm_args[@]}"; fi
if ((psm_board)); then python3 -IB "$root/$src/check_psm_board.py" "$work/libPSM_Manifest.so.1"; fi
mkdir "$work/original" "$work/staged"
cleanup() {
    if mountpoint -q "$work/staged"; then umount "$work/staged"; fi
    if mountpoint -q "$work/original"; then umount "$work/original"; fi
    rmdir "$work/staged" "$work/original"
}
trap cleanup EXIT
cp --sparse=always "$base" "$work/helper.img"
mount -t vfat -o loop,ro "$base" "$work/original"
mount -t vfat -o loop,rw "$work/helper.img" "$work/staged"
dst="$work/staged/adapter"
if ((cid_panel)); then
    test ! -e "$dst/ButtonPublisherForFHI" && test ! -e "$dst/libgr86-cid-panel.so" || exit 1
    cp "$work/libgr86-cid-panel.so" "$src/ButtonPublisherForFHI" "$dst/"
fi
if ((cid_format)); then
    wfd=vmware/libgr86_dual_wfd_screen_proxy.so
    echo "2bc90cb39ee951d948ed56b7bf1e4520ff342e98cbcd52dea04113000b07eef7  $work/original/$wfd" | sha256sum -c --status -
    cp "$work/libgr86_dual_wfd_screen_proxy.so" "$work/staged/$wfd"
fi
test -f "$dst/gr86-late-service-observer.sh"
test ! -e "$dst/slm"
test ! -e "$dst/boot-events"
cp "$work/boot-events" "$dst/boot-events"
cp "$src/slm-verbose.sh" "$dst/slm"
if ((host_pps)); then
    test ! -e "$dst/host-pps.sh" || exit 1
    cp "$src/host-pps.sh" "$dst/"
fi
if ((pipe_cpus)); then
    test ! -e "$dst/slay" || exit 1
    cp "$src/slay-pipe-cpus.sh" "$dst/slay"
fi
cp "$src/observe-stock-start.sh" "$dst/gr86-late-service-observer.sh"
if ((router_status)); then
    test -f "$dst/libgr86-windowrouter-spawn-probe.so"
    cp "$work/libgr86-windowrouter-spawn-probe.so" "$dst/"
fi
if ((observe_bus)); then
    test ! -e "$dst/observe-bus" || exit 1
    touch "$dst/observe-bus"
fi
if ((bus_wait)); then
    test ! -e "$dst/libgr86-bus-wait.so" || exit 1
    cp "$work/libgr86-bus-wait.so" "$dst/libgr86-bus-wait.so"
fi
if ((lean_bus)); then
    # Only the NIC adaptation. The old helper logged each of the first
    # 512 socket operations to a guest file on the live service path.
    test -f "$dst/bus_proxy"
    cp "$src/bus_proxy" "$dst/bus_proxy"
    test ! -e "$dst/lean-bus" || exit 1
    touch "$dst/lean-bus"
fi
if ((observe_home_dlt)); then
    test ! -e "$dst/observe-home-dlt" || exit 1
    touch "$dst/observe-home-dlt"
fi
if ((animation_cpus)); then
    test ! -e "$dst/animation-cpus" || exit 1
    touch "$dst/animation-cpus"
fi
if ((gpu_clients)); then
    # Use the original A14 process paths from /scripts/graphics-setup.sh
    # and /scripts/qnx_early_setup.sh. Leave the VMware hardware config
    # visible in the actual command line and keep the real endpoint waits.
    dual=tools/graphics/dual_wfd
    cmp "$dst/graphics-setup-vmvga.sh" "$dual/graphics-setup-vmvga-dual.sh"
    cmp "$dst/gpuhighpri3" "$dual/gpuhighpri3-dual"
    test ! -e "$dst/gpuhighpri2"
    sed -e '/^GRAPHICS_ROOT=/i ln -Psf /sbin/screen /sbin/gpuhighpri1' \
        -e 's|^on -C1 /sbin/screen -c "$config" &$|on -C1 gpuhighpri1 -c "$config"|' \
        -e '/^pidin -p screen threads/d' -e '/^grep screen /d' \
        "$dual/graphics-setup-vmvga-dual.sh" > "$work/graphics-setup-vmvga.sh"
    if ((native_names)); then
        sed -e '/^exec /i PATH=/usr/local/base/usr/bin:/sbin:/bin:/usr/sbin:/usr/bin:/proc/boot; export PATH' \
            -e 's|^exec /usr/local/base/usr/bin/MIDDraw |exec gpuhighpri3 |' \
            "$dual/gpuhighpri3-dual" > "$work/gpuhighpri3"
        grep -Fq 'exec gpuhighpri3 ' "$work/gpuhighpri3"
    else
        sed 's|^exec /usr/local/base/usr/bin/MIDDraw |exec /usr/local/base/usr/bin/gpuhighpri3 |' \
            "$dual/gpuhighpri3-dual" > "$work/gpuhighpri3"
        grep -Fq 'exec /usr/local/base/usr/bin/gpuhighpri3 ' "$work/gpuhighpri3"
    fi
    cp "$dual/gpuhighpri2-dual" "$work/gpuhighpri2"
    grep -Fqx 'on -C1 gpuhighpri1 -c "$config"' "$work/graphics-setup-vmvga.sh"
    for name in graphics-setup-vmvga.sh gpuhighpri2 gpuhighpri3; do
        sh -n "$work/$name"
        cp "$work/$name" "$dst/$name"
    done
fi
if ((observe_sc)); then
    test ! -e "$dst/SlaveController" && test ! -e "$dst/libgr86-sc-observe.so" || exit 1
    cp "$src/SlaveController" "$dst/SlaveController"
    cp "$work/libgr86-sc-observe.so" "$dst/libgr86-sc-observe.so"
fi
if ((observe_stc)); then
    test ! -e "$dst/stc" && test ! -e "$dst/libgr86-stc-observe.so" || exit 1
    cp "$src/stc" "$dst/stc"
    cp "$work/libgr86-stc-observe.so" "$dst/libgr86-stc-observe.so"
fi
if ((observe_canmid)); then
    test ! -e "$dst/CANMID_UART" && test ! -e "$dst/libgr86-canmid-observe.so" || exit 1
    cp "$src/CANMID_UART" "$dst/CANMID_UART"
    cp "$work/libgr86-canmid-observe.so" "$dst/libgr86-canmid-observe.so"
fi
if ((delivery || board)); then
    test ! -e "$dst/PBM" && test ! -e "$dst/libgr86-pbm-delivery.so" || exit 1
    test ! -e "$dst/board" || exit 1
    cp "$src/PBM" "$dst/PBM"
fi
if ((board)); then
    mkdir "$dst/board"
    cp "$work/libPBM_Manifest.so.1" "$dst/board/"
fi
if ((psm_board)); then
    test ! -e "$dst/psm" && test ! -e "$dst/psm-board" || exit 1
    mkdir "$dst/psm-board"
    cp "$work/libPSM_Manifest.so.1" "$dst/psm-board/"
    cp "$src/psm" "$dst/psm"
fi
if ((delivery)); then
    cp "$work/libgr86-pbm-delivery.so" "$dst/libgr86-pbm-delivery.so"
fi
if ((native_names)); then
    native_commands=(bus_proxy windowrouter)
    if ((observe_sc)); then native_commands+=(SlaveController); fi
    if ((observe_stc)); then native_commands+=(stc); fi
    if ((observe_canmid)); then native_commands+=(CANMID_UART); fi
    for name in "${native_commands[@]}"; do
        test -f "$dst/$name"
        cp "$src/native_names/launch-stock.sh" "$dst/$name"
    done
    for name in io-pkt-v6-hc ifconfig gr86-native-vp0.sh; do
        cp "$src/native_names/$name" "$dst/$name"
    done
fi
umount "$work/staged"
mount -t vfat -o loop,ro "$work/helper.img" "$work/staged"
cmp "$work/boot-events" "$dst/boot-events"
if ((cid_panel)); then
    cmp "$work/libgr86-cid-panel.so" "$dst/libgr86-cid-panel.so"
    cmp "$src/ButtonPublisherForFHI" "$dst/ButtonPublisherForFHI"
fi
cmp "$src/slm-verbose.sh" "$dst/slm"
if ((pipe_cpus)); then cmp "$src/slay-pipe-cpus.sh" "$dst/slay"; fi
if ((host_pps)); then cmp "$src/host-pps.sh" "$dst/host-pps.sh"; fi
cmp "$src/observe-stock-start.sh" "$dst/gr86-late-service-observer.sh"
if ((router_status)); then cmp "$work/libgr86-windowrouter-spawn-probe.so" "$dst/libgr86-windowrouter-spawn-probe.so"; fi
if ((animation_cpus)); then test -f "$dst/animation-cpus"; fi
if ((observe_home_dlt)); then test -f "$dst/observe-home-dlt"; fi
if ((observe_bus)); then test -f "$dst/observe-bus"; fi
if ((bus_wait)); then cmp "$work/libgr86-bus-wait.so" "$dst/libgr86-bus-wait.so"; fi
if ((lean_bus)); then test -f "$dst/lean-bus"; fi
if ((native_names)); then
    for name in "${native_commands[@]}"; do
        cmp "$src/native_names/launch-stock.sh" "$dst/$name"
    done
    for name in io-pkt-v6-hc ifconfig gr86-native-vp0.sh; do
        cmp "$src/native_names/$name" "$dst/$name"
    done
elif ((lean_bus)); then cmp "$src/bus_proxy" "$dst/bus_proxy"; fi
if ((gpu_clients)); then
    for name in graphics-setup-vmvga.sh gpuhighpri2 gpuhighpri3; do
        cmp "$work/$name" "$dst/$name"
    done
fi
if ((observe_sc)); then
    if ((!native_names)); then cmp "$src/SlaveController" "$dst/SlaveController"; fi
    cmp "$work/libgr86-sc-observe.so" "$dst/libgr86-sc-observe.so"
fi
if ((observe_stc)); then
    if ((!native_names)); then cmp "$src/stc" "$dst/stc"; fi
    cmp "$work/libgr86-stc-observe.so" "$dst/libgr86-stc-observe.so"
fi
if ((observe_canmid)); then
    if ((!native_names)); then cmp "$src/CANMID_UART" "$dst/CANMID_UART"; fi
    cmp "$work/libgr86-canmid-observe.so" "$dst/libgr86-canmid-observe.so"
fi
if ((delivery || board)); then
    cmp "$src/PBM" "$dst/PBM"
fi
if ((board)); then
    cmp "$work/libPBM_Manifest.so.1" "$dst/board/libPBM_Manifest.so.1"
fi
if ((psm_board)); then
    cmp "$work/libPSM_Manifest.so.1" "$dst/psm-board/libPSM_Manifest.so.1"
    cmp "$src/psm" "$dst/psm"
fi
if ((delivery)); then
    cmp "$work/libgr86-pbm-delivery.so" "$dst/libgr86-pbm-delivery.so"
fi
while IFS= read -r -d '' name; do
    if ((cid_format)) && [[ "$name" == "./$wfd" ]]; then
        cmp "$work/libgr86_dual_wfd_screen_proxy.so" "$work/staged/$wfd"
        continue
    fi
    if ((router_status)) && [[ "$name" == ./adapter/libgr86-windowrouter-spawn-probe.so ]]; then continue; fi
    if ((native_names)); then
        case "$name" in
            ./adapter/bus_proxy|./adapter/windowrouter|./adapter/io-pkt-v6-hc|./adapter/ifconfig) continue ;;
        esac
    fi
    if ((lean_bus)) && [[ "$name" == ./adapter/bus_proxy ]]; then continue; fi
    if ((gpu_clients)) && [[ "$name" == ./adapter/graphics-setup-vmvga.sh || "$name" == ./adapter/gpuhighpri3 ]]; then
        continue
    fi
    if [[ $name != ./adapter/gr86-late-service-observer.sh ]]; then
        cmp "$work/original/$name" "$work/staged/$name"
    fi
done < <(cd "$work/original" && find . -type f -print0)
cleanup
trap - EXIT
echo "TRACE_HELPER=${work#"$root/"}/helper.img"
sha256sum "$work/helper.img"
