#!/bin/bash
# Called only on the new serialized copy created by stage_scene.ps1.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out=${1:?missing staging directory}
[[ "$out" =~ ^tmp/stock-linux-pair\.[a-zA-Z0-9]{8}$ ]]
[[ "$(realpath "$out")" == "$PWD/$out" ]]
[[ "$(tr -d '\r\n' < "$out/scene-stage.txt")" == "${out##*/}" ]]
[[ "$2" == mesa || "$2" == mesa-local || "$2" == unchanged ]]
display=${3:-keep}
[[ "$display" == keep || "$display" == rebuild ]]
order=${4:-stock}
[[ "$order" == stock || "$order" == notify ]]
background=${5:-keep}
[[ "$background" == keep || "$background" == omit ]]
tx_kib=${6:-128}
[[ "$tx_kib" == 128 || "$tx_kib" == 192 || "$tx_kib" == 208 ]]
video=${7:-stock}
[[ "$video" == stock || "$video" == software || "$video" == check || "$video" == observe || "$video" == surface ]]
clock_mode=${8:-off}
[[ "$clock_mode" == off || "$clock_mode" == measure ]]
cpu_mode=${9:-stock}
[[ "$cpu_mode" == stock || "$cpu_mode" == all3 ]]
key_mode=${10:-off}
[[ "$key_mode" == off || ( "$key_mode" == panel && "$display" == rebuild ) ]]
load_mode=${11:-off}
[[ "$load_mode" == off || "$load_mode" == observe ]]
link_mode=${12:-off}
[[ "$link_mode" == off || "$link_mode" == isolated ]]
usb_mode=${13:-off}
[[ "$usb_mode" == off || "$usb_mode" == observe ]]
[[ $# -le 13 ]]
src=tools/graphics/stock_systemd_adapter
image=$out/root-air-transmitter.img
log=$out/scene-stage.log
test -f "$image" && test ! -L "$image" && test ! -e "$log"
test "$(stat -c %h "$image")" = 1
test "$(stat -c %s "$image")" = 3670016000
put_new() {
    local source=$1 dest=$2 mode=${3:-0644}
    if debugfs -R "stat $dest" "$image" 2>/dev/null | grep -q '^Inode:'; then exit 2; fi
    debugfs -w -R "write $source $dest" "$image" >> "$log" 2>&1
    debugfs -w -R "set_inode_field $dest mode 010$mode" "$image" >> "$log" 2>&1
    debugfs -R "stat $dest" "$image" 2>/dev/null | grep "Mode:  $mode" >> "$log"
    debugfs -R "dump $dest $out/check" "$image" >> "$log" 2>&1
    cmp "$source" "$out/check"
    unlink "$out/check"
}
debugfs -R "dump /etc/xdg/weston/weston-gr86-emulator.ini $out/config" "$image" >> "$log" 2>&1
cmp "$out/config" "$out/weston-after.ini"
if [[ "$background" == omit ]]; then
    # A14's DRM background helper can feed a solid-fill image with no
    # bitmap format to the nested Pixman renderer. Its IVI option 0 omits
    # only that helper. Preserve the original file and all other settings.
    test "$(grep -cx 'bkgnd-surface-id=9999' "$out/config")" -eq 1
    sed 's/^bkgnd-surface-id=9999$/bkgnd-surface-id=0/' "$out/config" > "$out/weston-gr86-pixman.ini"
    sed 's/^bkgnd-surface-id=0$/bkgnd-surface-id=9999/' "$out/weston-gr86-pixman.ini" | cmp - "$out/config"
    put_new "$out/weston-gr86-pixman.ini" /etc/xdg/weston/weston-gr86-pixman.ini
    override=/etc/systemd/system/weston.service.d/10-gr86-virtual-display.conf
    debugfs -R "dump $override $out/weston-original.conf" "$image" >> "$log" 2>&1
    # The dual-output image retains the nested backend's --sprawl.
    sed 's/--backend=wayland-backend.so --use-pixman/--backend=wayland-backend.so --sprawl --use-pixman/' \
        "$src/weston-dropin.conf" | cmp - "$out/weston-original.conf"
    sed 's|--config=/etc/xdg/weston/weston-gr86-emulator.ini |--config=/etc/xdg/weston/weston-gr86-pixman.ini |' \
        "$out/weston-original.conf" > "$out/weston-pixman.conf"
    grep -Fq -- '--config=/etc/xdg/weston/weston-gr86-pixman.ini ' "$out/weston-pixman.conf"
    debugfs -w -R "rm $override" "$image" >> "$log" 2>&1
    put_new "$out/weston-pixman.conf" "$override"
fi
if [[ "$display" == rebuild ]]; then
    # Restrict replacement to the verified emulator compositor in the
    # original dual-output base. No change to the guest's Weston or IVI.
    target=/opt/gr86-emulator/gr86-compositor
    debugfs -R "dump $target $out/compositor-before" "$image" >> "$log" 2>&1
    # Compare the prior guest copy with this exact local build below.
    sh "$src/build_compositor.sh" "$out"
    cmp "$out/compositor-before" "$out/gr86-compositor"
    debugfs -w -R "rm $target" "$image" >> "$log" 2>&1
    put_new "$out/gr86-compositor" "$target" 0755
    sha256sum "$out/gr86-compositor" > "$out/compositor.sha256"
    unit=/etc/systemd/system/gr86-virtual-display.service
    debugfs -R "dump $unit $out/display-before.service" "$image" >> "$log" 2>&1
    echo "eb5f1b14e56d67574c191dff076f0835b5da30bdf116ed3282fcb20d5e23afc6  $out/display-before.service" | sha256sum -c --status -
    # Keep stderr in the journal. Only the compositor's fixed input-status
    # markers go to the paired guest's private serial console.
    sed -e 's/^Environment=GR86_QEMU_TABLET_INPUT=1$/Environment=GR86_QEMU_TABLET_INPUT=wait/' \
        -e '/^\[Service\]$/a Environment=GR86_QEMU_SCANOUT_ONLY=1\nStandardOutput=tty\nStandardError=journal\nTTYPath=/dev/ttyS0' \
        "$out/display-before.service" > "$out/display-after.service"
    grep -qx 'Environment=GR86_QEMU_TABLET_INPUT=wait' "$out/display-after.service"
    grep -qx 'Environment=GR86_QEMU_SCANOUT_ONLY=1' "$out/display-after.service"
    grep -qx 'TTYPath=/dev/ttyS0' "$out/display-after.service"
    if [[ "$key_mode" == panel ]]; then
        sed -i '/^Environment=GR86_QEMU_SCANOUT_ONLY=1$/a Environment=GR86_PANEL_KEYS=1' "$out/display-after.service"
        test "$(grep -cx 'Environment=GR86_PANEL_KEYS=1' "$out/display-after.service")" = 1
    fi
    debugfs -w -R "rm $unit" "$image" >> "$log" 2>&1
    put_new "$out/display-after.service" "$unit"
fi
snapshot=/opt/gr86-emulator/gr86-state-snapshot.sh
debugfs -R "dump $snapshot $out/snapshot-before" "$image" >> "$log" 2>&1
cmp "$src/observe/gr86-state-snapshot.sh" "$out/snapshot-before"
sh -n "$src/observe/gr86-scene.sh"
put_new "$src/observe/gr86-scene.sh" /opt/gr86-emulator/gr86-scene.sh
# A14 may remount /log read-only during shutdown. Build the snapshot in
# tmpfs, then send the fixed summary independently of the /log copy.
sed -e 's|^out="/log/gr86-state-|out="/run/gr86-state-|' \
    -e 's/dlt.service gr86-dlt-observe.service;/dlt.service system_setting_service.service vrh.service tel.service carplay.service carplay_ps.service gr86-dlt-observe.service;/' \
    "$src/observe/gr86-state-snapshot.sh" > "$out/snapshot-after"
echo '/bin/sh /opt/gr86-emulator/gr86-scene.sh >> "$out" 2>/dev/null || :' >> "$out/snapshot-after"
if [[ "$link_mode" == isolated ]]; then
    # A14 coldplugs ttyS* only below PCI dw-apb-uart. QEMU provides the
    # isolated radio's COM2 as an ISA UART. Translate just that device path
    # in the existing emulator config, leaving the factory values and
    # kmodule_loader ordering intact. Never include the serial console.
    early=/etc/kmodule_loader_cfg/early-devices-emulator.conf
    debugfs -R "dump $early $out/early-before.conf" "$image" >> "$log" 2>&1
    echo "da949cdfc9acc0f43171f0cf70008c3b040743ed1cbae02638b7462170f10728  $out/early-before.conf" | sha256sum -c --status -
    awk -F ';' '
        $1 ~ /^ttyS\*[[:space:]]*$/ {
            if ($2 !~ /^[[:space:]]*root,serial,666[[:space:]]*$/ ||
                $3 !~ /\/dw-apb-uart\.\*\/tty$/) exit 1
            print "/dev/ttyS1 ;" $2
            mapped++
            next
        }
        { print }
        END { if (mapped != 1) exit 1 }
    ' "$out/early-before.conf" > "$out/early-projection.conf"
    debugfs -w -R "rm $early" "$image" >> "$log" 2>&1
    put_new "$out/early-projection.conf" "$early"
    sh -n "$src/projection/projection-link.sh"
    sh -n "$src/projection/controller-network.sh"
    sh -n "$src/projection/receiver-network.sh"
    put_new "$src/projection/controller-network.sh" /opt/gr86-emulator/controller-network.sh 0755
    put_new "$src/projection/receiver-network.sh" /opt/gr86-emulator/receiver-network.sh 0755
    sh -n "$src/projection/udp-check.sh"
    sh "$src/build_process_load.sh" "$out" udp-check
    put_new "$out/gr86-udp-check" /opt/gr86-emulator/gr86-udp-check 0755
    put_new "$src/observe/phone-services.sh" /opt/gr86-emulator/phone-services.sh
    put_new "$src/projection/udp-check.sh" /opt/gr86-emulator/udp-check.sh 0755
    for unit in gr86-projection-link.service gr86-udp-check.service; do
        put_new "$src/projection/$unit" "/etc/systemd/system/$unit"
        parent=multi-user.target
        if [[ "$unit" == gr86-udp-check.service ]]; then
            # A14 requests the receiver dynamically. "After" alone at
            # multi-user time does not wait for a future transaction.
            parent=carplay.service
            debugfs -w -R "mkdir /etc/systemd/system/$parent.wants" "$image" >> "$log" 2>&1
        fi
        want=/etc/systemd/system/$parent.wants/$unit
        debugfs -w -R "symlink $want ../$unit" "$image" >> "$log" 2>&1
        debugfs -R "stat $want" "$image" 2>/dev/null | grep -Fq "Fast link dest: \"../$unit\""
    done
    put_new "$src/projection/projection-link.sh" /opt/gr86-emulator/projection-link.sh 0755
    printf '\n' >> "$out/snapshot-after"
    cat "$src/observe/projection-summary.sh" >> "$out/snapshot-after"
    printf '\n' >> "$out/snapshot-after"
    cat "$src/observe/phone-services.sh" >> "$out/snapshot-after"
    printf '\n' >> "$out/snapshot-after"
    cat "$src/observe/media-summary.sh" >> "$out/snapshot-after"
    printf '\n' >> "$out/snapshot-after"
    cat "$src/observe/network-storage.sh" >> "$out/snapshot-after"
    printf '\n' >> "$out/snapshot-after"
    cat "$src/observe/telephone-hardware.sh" >> "$out/snapshot-after"
fi
if [[ "$usb_mode" == observe ]]; then
    printf '\n' >> "$out/snapshot-after"
    cat "$src/observe/usb-summary.sh" >> "$out/snapshot-after"
    printf '\n' >> "$out/snapshot-after"
    cat "$src/observe/usb-stock-summary.sh" >> "$out/snapshot-after"
fi
printf '\n' >> "$out/snapshot-after"
cat "$src/observe/serial-summary.sh" >> "$out/snapshot-after"
sh -n "$out/snapshot-after"
debugfs -w -R "rm $snapshot" "$image" >> "$log" 2>&1
put_new "$out/snapshot-after" "$snapshot"
if [[ "$order" == notify ]]; then
    # The nested Wayland socket does not exist until the emulator's parent
    # display and Weston have initialized. Use the existing systemd signal.
    debugfs -R "dump /lib/systemd/system/weston.service $out/weston.service" "$image" >> "$log" 2>&1
    tr -d '\r' < "$out/weston.service" | grep -qx 'Type=notify'
    grep -Fq -- '--modules=systemd-notify.so' "$src/weston-dropin.conf"
    printf '%s\n' '[Unit]' 'Wants=weston.service' 'After=weston.service' > "$out/air-display.conf"
    put_new "$out/air-display.conf" /etc/systemd/system/adobeair.service.d/15-gr86-display-ready.conf
fi
if [[ "$2" == mesa || "$2" == mesa-local ]]; then
    clients=(system_setting_service vrh)
    if [[ "$2" == mesa-local ]]; then
        # The A14 telephone service also creates an EGL client for its
        # steering-switch watcher. Its factory script starts proc_tel.
        clients+=(tel)
        # These A14 clients use DT_RPATH=/usr/lib64. The loader
        # otherwise combines factory EGL with the emulator swrast driver.
        # Keep only the matched Mesa libraries local to the affected units.
        graphics=""
        for module in libglapi.so.0 libgbm.so.1 libEGL.so.1; do
            path=/opt/gr86-emulator/lib/$module
            debugfs -R "dump $path $out/$module" "$image" >> "$log" 2>&1
            readelf -d "$out/$module" | grep -F "(SONAME)" | grep -F "[$module]" >> "$log"
            graphics="${graphics:+$graphics:}$path"
        done
    fi
    for name in "${clients[@]}"; do
        dir=/etc/systemd/system/$name.service.d
        debugfs -R "dump /lib/systemd/system/$name.service $out/$name.service" "$image" >> "$log" 2>&1
        # A14's VRH unit uses CRLF. Normalize only for the two comparisons.
        launcher=$name
        if [[ "$name" == tel ]]; then
            launcher=start_tel_service.sh
            debugfs -R "dump /usr/bin/$launcher $out/$launcher" "$image" >> "$log" 2>&1
            tr -d '\r' < "$out/$launcher" | grep -Fqx '/usr/bin/proc_tel'
        fi
        tr -d '\r' < "$out/$name.service" | grep -Fqx "ExecStart=/usr/bin/$launcher"
        existing=$(sed -n 's/^Environment=LD_LIBRARY_PATH=//p' "$out/$name.service" | sed 's/[[:space:]]*$//')
        [[ -z "$existing" || "$existing" =~ ^/[A-Za-z0-9_/:.-]+$ ]]
        if [[ "$name" == vrh ]]; then test -n "$existing"; fi
        if debugfs -R "stat $dir" "$image" 2>/dev/null | grep -q '^Inode:'; then exit 2; fi
        debugfs -w -R "mkdir $dir" "$image" >> "$log" 2>&1
        {
            echo '[Service]'
            echo 'Environment=LIBGL_DRIVERS_PATH=/opt/gr86-emulator/dri'
            echo 'Environment=GALLIUM_DRIVER=softpipe'
            echo "Environment=LD_LIBRARY_PATH=/opt/gr86-emulator/lib${existing:+:$existing}"
            if [[ "$2" == mesa-local ]]; then
                echo "Environment=LD_PRELOAD=$graphics"
            fi
        } > "$out/$name.conf"
        put_new "$out/$name.conf" "$dir/10-gr86-emulator-mesa.conf"
    done
fi
if [[ "$tx_kib" != 128 ]]; then
    # Isolated comparison of the A14 sender's built-in socket option under
    # TCG backpressure. Retain the stock unit and keep 128 as the default.
    unit=/lib/systemd/system/bus_proxy.service
    debugfs -R "dump $unit $out/bus_proxy.service" "$image" >> "$log" 2>&1
    echo "582a910d6d1f3d1b3b773b72c075e69ad0b66ad8658c4b92fa59f23324d0b096  $out/bus_proxy.service" | sha256sum -c --status -
    line=$(grep '^ExecStart=/usr/bin/bus_proxy .* --txbufsize=128$' "$out/bus_proxy.service")
    test "$(grep -c '^ExecStart=' "$out/bus_proxy.service")" = 1
    dir=/etc/systemd/system/bus_proxy.service.d
    if debugfs -R "stat $dir" "$image" 2>/dev/null | grep -q '^Inode:'; then exit 2; fi
    debugfs -w -R "mkdir $dir" "$image" >> "$log" 2>&1
    printf '[Service]\nExecStart=\n%s%s\n' "${line%128}" "$tx_kib" > "$out/virtual-link.conf"
    put_new "$out/virtual-link.conf" "$dir/10-gr86-virtual-link.conf"
fi
if [[ "$cpu_mode" == all3 ]]; then
    # Opt-in comparison. The A14 kernel boots all three vCPUs here but
    # PID 1 and services otherwise inherit the CPU0-only startup mask.
    configdir=/etc/systemd/system.conf.d
    if ! debugfs -R "stat $configdir" "$image" 2>/dev/null | grep -q '^Inode:'; then
        debugfs -w -R "mkdir $configdir" "$image" >> "$log" 2>&1
    fi
    printf '[Manager]\nCPUAffinity=0 1 2\n' > "$out/affinity.conf"
    put_new "$out/affinity.conf" "$configdir/90-gr86-virtual-cpus.conf"
fi
if [[ "$video" != stock ]]; then
    # Only a disposable, hash-checked boot copy is ever passed to this stage.
    source "$src/stage_video.sh"
    stage_software_video "$video"
fi
if [[ "$load_mode" == observe ]]; then
    sh "$src/build_process_load.sh" "$out"
    put_new "$out/gr86-process-load" /opt/gr86-emulator/gr86-process-load 0755
    cat > "$out/gr86-process-load.service" <<'UNIT'
[Unit]
Description=A14 emulator graphics scheduling observation
DefaultDependencies=no
After=weston.service
[Service]
Type=simple
ExecStart=/bin/sh -c 'exec /opt/gr86-emulator/gr86-process-load >/dev/ttyS0'
LimitCORE=0
UNIT
    put_new "$out/gr86-process-load.service" /etc/systemd/system/gr86-process-load.service
    want=/etc/systemd/system/multi-user.target.wants/gr86-process-load.service
    debugfs -w -R "symlink $want ../gr86-process-load.service" "$image" >> "$log" 2>&1
    debugfs -R "stat $want" "$image" 2>/dev/null | grep -q 'Type: symlink'
fi
if [[ "$clock_mode" == measure ]]; then
    # Diagnostic copy only. No sysfs writes, no clocksource switching, and
    # no service depends on this probe reaching completion.
    sh "$src/build_clock_check.sh" "$out"
    put_new "$out/gr86-clock-check" /opt/gr86-emulator/gr86-clock-check 0755
    sh -n "$src/observe/clock-check.sh"
    put_new "$src/observe/clock-check.sh" /opt/gr86-emulator/clock-check.sh 0755
    cat > "$out/gr86-clock-check.service" <<'UNIT'
[Unit]
Description=GR86 guest monotonic clock and vCPU skew observation
DefaultDependencies=no
After=weston.service carplay_ps.service
[Service]
Type=simple
CPUAffinity=0 1 2
ExecStart=/bin/sh /opt/gr86-emulator/clock-check.sh
LimitCORE=0
UNIT
    put_new "$out/gr86-clock-check.service" /etc/systemd/system/gr86-clock-check.service
    want=/etc/systemd/system/multi-user.target.wants/gr86-clock-check.service
    debugfs -w -R "symlink $want ../gr86-clock-check.service" "$image" >> "$log" 2>&1
    debugfs -R "stat $want" "$image" 2>/dev/null | grep -q 'Type: symlink'
fi
e2fsck -fn "$image" >> "$log" 2>&1
echo "SCENE_CLOCK=$clock_mode"
echo "SCENE_CPU_MASK=$cpu_mode"
echo "SCENE_KEYS=$key_mode"
echo "SCENE_LOAD=$load_mode"
echo "SCENE_PROJECTION_LINK=$link_mode"
echo "SCENE_USB_OBSERVE=$usb_mode"
echo "SCENE_CARPLAY_VIDEO=$video"
echo "SCENE_BUS_TX_KIB=$tx_kib"
echo "SCENE_CLIENTS=$2"
