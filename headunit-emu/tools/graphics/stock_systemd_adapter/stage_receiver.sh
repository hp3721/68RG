#!/bin/bash
# Make a separate, disposable emulator root from the pinned telephone build.
# The optional PCI serial check has its own manifest and disposable copy.
set -euo pipefail
cd "$(dirname "$0")/../../.."
with_counts=0
case "$#:${1-}" in
    0:) profile=receiver ;;
    1:--phone-port) profile=phone-port ;;
    1:--phone-link) profile=phone-link ;;
    1:--sdp-counts) profile=sdp-counts; with_counts=1 ;;
    1:--iap-client) profile=iap-client; with_counts=1 ;;
    1:--iap-client-only) profile=iap-client-only ;;
    1:--iap-route) profile=iap-route ;;
    1:--iap-offer) profile=iap-offer ;;
    1:--iap-projection) profile=iap-projection ;;
    *) exit 2 ;;
esac
export LC_ALL=C
src=tools/graphics/stock_systemd_adapter/projection
home=tmp/a14-home
for directory in tmp "$home"; do
    test "$(realpath "$directory")" = "$(pwd -P)/$directory"
done
idle() {
    test ! -e tmp/qemu_slot.lock && test ! -L tmp/qemu_slot.lock || exit 2
}
idle
test ! -L "$home/tel-profile.json"
test ! -L "$home/$profile.json"
hash=$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8-sig"))["linux"]["sha256"].lower())' "$home/tel-profile.json")
[[ "$hash" =~ ^[a-f0-9]{64}$ ]]
base=$(python3 -B - "$home/tel-profile.json" "$hash" <<'PY'
import json, re, sys
with open(sys.argv[1], encoding="utf-8-sig") as f:
    image = json.load(f)["linux"]
if (image["sha256"].lower() != sys.argv[2] or not re.fullmatch(
        r"tmp/stock-linux-pair\.[a-zA-Z0-9]{8}/root-air-transmitter\.img", image["file"])):
    raise SystemExit("Expected verified A14 telephone observer image")
print(image["file"])
PY
)
test "$(realpath -e "$base")" = "$(pwd -P)/$base"
test "$(stat -c %s "$base")" = 3670016000
for file in receiver-network.sh projection-link.sh; do
    test -f "$src/$file" && test ! -L "$src/$file"
    sh -n "$src/$file"
done
observe=tools/graphics/stock_systemd_adapter/observe
for observer in receiver-interface.sh player-status.sh; do
    test -f "$observe/$observer" && test ! -L "$observe/$observer"
    sh -n "$observe/$observer"
done
out=$(mktemp -d tmp/stock-linux-pair.XXXXXXXX)
export TMPDIR="$PWD/$out"
if test "$with_counts" = 1 || test "$profile" = iap-projection; then
    counters=$observe/sdp-counts.sh
    if test "$profile" = iap-projection; then counters=$observe/rx-entries.sh; fi
    sh -n "$counters"
    python3 -B - "$counters" <<'PY'
import hashlib, pathlib, re, subprocess, sys
script = pathlib.Path(sys.argv[1]).read_text("ascii")
seen = set()
images = (
    ("", "5078-libwcm.so-66a79069db.elf", "66a79069db2eadada3e5646a5fba23eff1d34a8472cad85bbaa02968f6822b9c"),
    ("manager_", "5298-libwccm.so-0e67e6943a.elf", "0e67e6943a6e8ce239e120b831b9c2d1b48797b2562b8b15d46841cc598f784c"),
)
if pathlib.Path(sys.argv[1]).name == "rx-entries.sh":
    images = (
        ("core_", "1647-libcarplay-plugin-core.so-b19bc7d3a0.elf", "b19bc7d3a0a33eeb8b54f35b5b0fb7e1c45e9ef0ae0608588f38bf3ffac9bb90"),
        ("composite_", "5496-libcarplay_composite.so-9e41e9749f.elf", "9e41e9749f76c86c61301b1ad547bab9505e40716fc2cf702980205cc8ccc5e4"),
        ("wcm_", *images[0][1:]),
    )
for prefix, filename, pin in images:
    lib = pathlib.Path("tmp/a14/disassembly") / filename
    if (lib.is_symlink() or hashlib.sha256(lib.read_bytes()).hexdigest() != pin
            or prefix + "pin=" + pin not in script.splitlines()):
        raise SystemExit("Expected the pinned A14 wireless library")
    def readelf(option):
        return subprocess.check_output(["readelf", "-W", option, str(lib)], text=True).splitlines()
    segment, = [line.split() for line in readelf("-l") if "LOAD" in line and " E " in line]
    offset, base, size = (int(segment[i], 16) for i in (1, 2, 5))
    symbols = {parts[7]: int(parts[1], 16) for line in readelf("--dyn-syms")
               if len(parts := line.split()) >= 8 and parts[3] == "FUNC" and parts[6] != "UND"}
    points = script.split("\n" + prefix + "points='\n", 1)[1].split("\n'\n", 1)[0].splitlines()
    for line in points:
        name, text, symbol = line.split()
        address = int(text, 16)
        if (not re.fullmatch("[a-z_]+", name) or name in seen or not offset <= address < offset + size
                or symbols.get(symbol) != base + address - offset):
            raise SystemExit("Wireless symbol mismatch: " + name)
        seen.add(name)
print("A14 counter symbols confirmed", len(seen))
PY
fi
if test "$with_counts" = 1; then
    # Resolve optional function entries from the pinned, derived ELFs. A
    # missing library or symbol disables only its own counters. The guest
    # checks the image hash again before arming each resolved entry.
    python3 -B - "$observe/sdp-counts.sh" "$out/sdp-counts.sh" <<'PY'
import hashlib, pathlib, subprocess, sys

libraries = {
    1682: ("/lib64/libipod-iap2-interface.so", "aa682ccbbf833bacdbb0424533fff854a5acad5a1b703520d1d9da1ff1b402f6"),
    1670: ("/lib64/libipod-iap2-transport.so", "be3bf9352fe471c25b6fa1473a73d1fe60fe95c3317960dafe19e568553cf3a8"),
    1678: ("/lib64/libipod-iap2_bluetooth_plugin.so", "fac3ea5f12b4945866e1b1aeaae665eae6e053459e3f573a6da92f810d9e9738"),
    1648: ("/lib64/libipod-iap2_usb_host_mode_plugin.so", "d0a28c7e125ae88bbe338503b9e8710ecbddcd2eb9bfe6f8daaf85b29de3c4b1"),
    1711: ("/lib64/libipod-iap2_usb_device_mode_plugin.so", "b151210224872a27a51b948a6ad2ff68cc2acf16a9fee24ced758871e1c5d3f2"),
    1710: ("/lib64/libipod-iap2_over_carplay_plugin.so", "1b7d177da52ca0271f01a5bc82bab3adae00906ced2e6cf9b2dbbe870a3c6696"),
    5496: ("/usr/lib64/libcarplay_composite.so", "9e41e9749f76c86c61301b1ad547bab9505e40716fc2cf702980205cc8ccc5e4"),
}
targets = (
    ("discovery", 1682, "iAP2ServiceDeviceDiscovered"),
    ("transport", 1670, "iAP2TransportInit"),
    ("bt_init", 1678, "iPodiAP2BTComInit"),
    ("detect", 1670, "iAP2LinkSendDetect_CB"),
    ("usb_host", 1648, "iPodiAP2USBHostComInit"),
    ("usb_device", 1711, "iPodiAP2USBDeviceComInit"),
    ("over_carplay", 1710, "iAP2OverCarPlayComInit"),
    ("session_start", 5496, "_ZN4adit7carplay30CCarplayAccessorControlAdapter14OnSessionStartENS0_20CarPlayTransportTypeE"),
)

def resolve(index, symbol):
    path, pin = libraries[index]
    lib = pathlib.Path("tmp/a14/disassembly") / f"{index}-{path.split('/')[-1]}-{pin[:10]}.elf"
    if lib.is_symlink() or not lib.is_file() or hashlib.sha256(lib.read_bytes()).hexdigest() != pin:
        raise ValueError

    def rows(option):
        text = subprocess.check_output(["readelf", "-W", option, str(lib)],
                                       text=True, stderr=subprocess.DEVNULL)
        return [line.split() for line in text.splitlines() if line.strip()]

    segment, = [row for row in rows("-l") if row[0] == "LOAD" and "E" in row]
    offset, base, size = (int(segment[i], 16) for i in (1, 2, 5))
    value, = [int(row[1], 16) for row in rows("--dyn-syms")
              if len(row) >= 8 and row[3] == "FUNC" and row[6] != "UND" and row[7] == symbol]
    if not base <= value < base + size:
        raise ValueError
    return f"{path} {offset + value - base:x} {pin}"

points = []
for field, index, symbol in targets:
    try:
        point = resolve(index, symbol)
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        point = "- - -"
    points.append(f"{field} {point}")
template = pathlib.Path(sys.argv[1]).read_text("ascii")
if template.count("\niap_points=''\n") != 1:
    raise SystemExit("Invalid A14 counter template")
script = template.replace("\niap_points=''\n", "\niap_points='\n" + "\n".join(points) + "\n'\n")
pathlib.Path(sys.argv[2]).write_text(script, "ascii")
PY
    sh -n "$out/sdp-counts.sh"
fi
case "$profile" in
    iap-route|iap-offer)
        sh tools/graphics/stock_systemd_adapter/build_process_load.sh "$out" iap-route
        sh tools/graphics/stock_systemd_adapter/build_iap_detection.sh "$out"
        if test "$profile" = iap-offer; then
            sh tools/graphics/stock_systemd_adapter/build_iap_offer.sh "$out"
        fi ;;
    iap-projection)
        sh tools/graphics/stock_systemd_adapter/build_process_load.sh "$out" iap-projection
        sh tools/graphics/stock_systemd_adapter/build_process_load.sh "$out" rx-entries
        sh tools/graphics/stock_systemd_adapter/build_iap_detection.sh "$out"
        sh tools/graphics/stock_systemd_adapter/build_iap_offer.sh "$out" projection
        sh tools/graphics/stock_systemd_adapter/build_projection_devices.sh "$out"
        # Observe only stock AirPlay method and SETUP milestones in this
        # disposable emulator profile. The probe does not alter responses.
        lib=tmp/broker-libs
        gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC -nostdlib \
            tools/bench/airplay_setup_probe.c \
            -Wl,-z,defs,-z,now,-z,relro,-z,noexecstack \
            -L"$lib" -l:libdl-2.24.so -l:libc-2.24.so \
            -o "$out/airplay-setup-probe.so"
        readelf -h "$out/airplay-setup-probe.so" | grep -q 'Machine:.*Advanced Micro Devices X86-64'
        if test "${GR86_STAGE_EMU_CARPLAY_UI:-0}" = 1; then
            gcc -std=gnu11 -O2 -Wall -Wextra -Werror -shared -fPIC -nostdlib \
                tools/bench/a14_emu_carplay_ui.c \
                -Wl,-z,defs,-z,now,-z,relro,-z,noexecstack \
                -L"$lib" -l:libdl-2.24.so -l:libc-2.24.so \
                -o "$out/a14-emu-carplay-ui.so"
            readelf -h "$out/a14-emu-carplay-ui.so" |
                grep -q 'Machine:.*Advanced Micro Devices X86-64'
        fi ;;
    iap-client|iap-client-only)
        sh tools/graphics/stock_systemd_adapter/build_process_load.sh "$out" iap-client ;;
    phone-port|phone-link)
        sh tools/graphics/stock_systemd_adapter/build_process_load.sh "$out" "$profile" ;;
esac
image=$out/root-air-transmitter.img
log=$out/receiver-stage.log
for name in weston-before.ini weston-after.ini; do
    item=$(dirname "$base")/$name
    test -f "$item" && test ! -L "$item"
    cp -- "$item" "$out/$name"
    cmp "$item" "$out/$name"
done
cp --sparse=always --reflink=auto -- "$base" "$image"
test "$(stat -c %h "$image")" = 1
test ! "$image" -ef "$base"
echo "$hash  $image" | sha256sum -c --status -
dest=/opt/gr86-emulator
debugfs -R "dump $dest/projection-link.sh $out/before" "$image" >> "$log" 2>&1
cmp "$src/projection-link.sh" "$out/before"
snap=$dest/gr86-state-snapshot.sh
debugfs -R "dump $snap $out/snapshot" "$image" >> "$log" 2>&1
cmp "$(dirname "$base")/after" "$out/snapshot"
printf '\n' >> "$out/snapshot"
cat "$observe/receiver-interface.sh" >> "$out/snapshot"
# The pinned summary closes and removes its scratch file. Give the two
# aggregate-only receiver observers their own serial output. No unit,
# socket or device is opened on behalf of a player.
printf '\n(\n    out=/dev/ttyS0\n' >> "$out/snapshot"
cat "$observe/player-status.sh" >> "$out/snapshot"
printf '\n) || :\n' >> "$out/snapshot"
if test "$with_counts" = 1; then
    printf '/bin/sh /opt/gr86-emulator/sdp-counts.sh sample >/dev/ttyS0 2>/dev/null || :\n' >> "$out/snapshot"
fi
sh -n "$out/snapshot"
idle
debugfs -w -R "rm $snap" "$image" >> "$log" 2>&1
debugfs -w -R "write $out/snapshot $snap" "$image" >> "$log" 2>&1
debugfs -w -R "set_inode_field $snap mode 0100644" "$image" >> "$log" 2>&1
debugfs -R "stat $snap" "$image" 2>/dev/null | grep 'Mode:  0644' >> "$log"
debugfs -R "dump $snap $out/snapshot.check" "$image" >> "$log" 2>&1
cmp "$out/snapshot" "$out/snapshot.check"
# The scene already installed both scripts. Verify both without replacing either.
for file in receiver-network.sh projection-link.sh; do
    debugfs -R "dump $dest/$file $out/$file.check" "$image" >> "$log" 2>&1
    cmp "$src/$file" "$out/$file.check"
done
if test "$profile" != receiver; then
    idle
    unit=gr86-$profile.service
    system=/etc/systemd/system
    install_extra() {
        local file=$1 target=$2 mode=$3
        test -f "$file" && test ! -L "$file"
        if debugfs -R "stat $target" "$image" 2>/dev/null | grep -q '^Inode:'; then exit 2; fi
        debugfs -w -R "write $file $target" "$image" >> "$log" 2>&1
        debugfs -w -R "set_inode_field $target mode 010$mode" "$image" >> "$log" 2>&1
        debugfs -R "stat $target" "$image" 2>/dev/null | grep "Mode:  $mode" >> "$log"
        debugfs -R "dump $target $out/${target##*/}.check" "$image" >> "$log" 2>&1
        cmp "$file" "$out/${target##*/}.check"
    }
    link_unit() {
        local want=$system/$1.wants/$2
        debugfs -w -R "symlink $want ../$2" "$image" >> "$log" 2>&1
        debugfs -R "stat $want" "$image" 2>/dev/null | grep -Fq "Fast link dest: \"../$2\""
    }
    if test "$with_counts" = 1; then
        install_extra "$out/sdp-counts.sh" "$dest/sdp-counts.sh" 0644
        counts=gr86-sdp-counts.service
        install_extra "$observe/$counts" "$system/$counts" 0644
        link_unit multi-user.target "$counts"
    fi
    if test "$profile" = iap-offer || test "$profile" = iap-projection; then
        # One optional drop-in on the private receiver copy. Keep the
        # factory service command, broker, unit graph and player untouched.
        player=$system/ipod-player.service.d
        debugfs -R "dump /lib/systemd/system/ipod-player.service $out/ipod-player.service" "$image" >> "$log" 2>&1
        grep -Fqx 'ExecStart=/bin/iPodPlayerCore.out -d iPodPlayerDeviceDetection' "$out/ipod-player.service"
        if grep -q 'LD_PRELOAD' "$out/ipod-player.service"; then exit 2; fi
        if debugfs -R "stat $player" "$image" 2>/dev/null | grep -q '^Inode:'; then exit 2; fi
        debugfs -w -R "mkdir $player" "$image" >> "$log" 2>&1
        debugfs -R "stat $player" "$image" 2>/dev/null | grep -q 'Type: directory'
        name=libgr86-virtual-offer.so
        if test "$profile" = iap-projection; then name=libgr86-projection-offer.so; fi
        install_extra "$out/$name" "$dest/$name" 0644
        printf '[Service]\nEnvironment=LD_PRELOAD=%s/%s\n' "$dest" "$name" > "$out/player-offer.conf"
        if test "$profile" = iap-projection; then
            install_extra "$out/player-offer.conf" "$player/20-gr86-projection-offer.conf" 0644
        else
            install_extra "$out/player-offer.conf" "$player/20-gr86-virtual-offer.conf" 0644
        fi
    fi
    if test "$profile" = iap-projection; then
        # Only this disposable projection guest gets receiver entry counts.
        # No stock service depends on the observer or waits for its samples.
        install_extra "$out/gr86-rx-entries" "$dest/gr86-rx-entries" 0755
        install_extra "$observe/rx-entries.sh" "$dest/rx-entries.sh" 0644
        install_extra "$observe/gr86-rx-entries.service" "$system/gr86-rx-entries.service" 0644
        link_unit multi-user.target gr86-rx-entries.service
        # Keep the actual service starts, the notify dependency and the
        # existing Wayland / GStreamer environment on this private copy.
        for svc in carplay iap2_service; do
            dir=$system/$svc.service.d
            debugfs -R "dump /lib/systemd/system/$svc.service $out/$svc.service" "$image" >> "$log" 2>&1
            grep -Fqx 'Type=notify' "$out/$svc.service"
            if grep -q 'LD_PRELOAD' "$out/$svc.service"; then exit 2; fi
            if test "$svc" = iap2_service; then
                grep -Fqx 'ExecStart=/bin/iap2_service' "$out/$svc.service"
                if debugfs -R "stat $dir" "$image" 2>/dev/null | grep -q '^Inode:'; then exit 2; fi
                debugfs -w -R "mkdir $dir" "$image" >> "$log" 2>&1
                extra=
            else
                grep -Fq '/bin/carplayd ' "$out/$svc.service"
                debugfs -R "dump $dir/20-gr86-software-video.conf $out/video.conf" "$image" >> "$log" 2>&1
                grep -Fq 'GST_PLUGIN_PATH=' "$out/video.conf"
                if grep -q 'LD_PRELOAD' "$out/video.conf"; then exit 2; fi
                install_extra "$out/libgr86-receiver-ec.so" "$dest/libgr86-receiver-ec.so" 0644
                install_extra "$out/airplay-setup-probe.so" "$dest/airplay-setup-probe.so" 0644
                extra="$dest/airplay-setup-probe.so:$dest/libgr86-receiver-ec.so:"
            fi
            debugfs -R "stat $dir" "$image" 2>/dev/null | grep -q 'Type: directory'
            name=libgr86-$svc-device.so
            install_extra "$out/$name" "$dest/$name" 0644
            printf '[Service]\nLimitCORE=0\nEnvironment=LD_PRELOAD=%s%s/%s\n' "$extra" "$dest" "$name" > "$out/$svc-device.conf"
            if test "$svc" = carplay; then
                printf 'Environment=GR86_AIRPLAY_EC=1\n' >> "$out/$svc-device.conf"
                printf 'Environment=GR86_AIRPLAY_PROBE_SERIAL=1\n' >> "$out/$svc-device.conf"
                if test "${GR86_STAGE_NATIVE_SCREEN_REQUEST:-0}" = 1; then
                    printf 'Environment=GR86_NATIVE_SCREEN_REQUEST=1\n' >> "$out/$svc-device.conf"
                fi
            fi
            install_extra "$out/$svc-device.conf" "$dir/30-gr86-projection-device.conf" 0644
        done
        if test "${GR86_STAGE_EMU_CARPLAY_UI:-0}" = 1; then
            # This disposable guest has no USB phone; the factory 0x4004
            # callback alone cannot identify transport on physical hardware.
            app=tmp/a14/disassembly/9300-carplay_ps-1d4f94d0b6.elf
            echo "1d4f94d0b67c84385a3d100739c11b7b3bc5611e97c42d8e35ccc822e8a8dfd0  $app" |
                sha256sum -c --status -
            debugfs -R "dump /usr/bin/carplay_ps $out/carplay_ps.elf" "$image" >> "$log" 2>&1
            cmp "$app" "$out/carplay_ps.elf"
            debugfs -R "dump /lib/systemd/system/carplay_ps.service $out/carplay_ps.service" \
                "$image" >> "$log" 2>&1
            grep -Fqx 'ExecStart=/usr/bin/carplay_ps' "$out/carplay_ps.service"
            dir=$system/carplay_ps.service.d
            if debugfs -R "stat $dir" "$image" 2>/dev/null | grep -q '^Inode:'; then exit 2; fi
            debugfs -w -R "mkdir $dir" "$image" >> "$log" 2>&1
            install_extra "$out/a14-emu-carplay-ui.so" "$dest/a14-emu-carplay-ui.so" 0644
            printf '[Service]\nEnvironment=LD_PRELOAD=%s/a14-emu-carplay-ui.so\nEnvironment=GR86_EMU_WIRELESS_ONLY=1\n' \
                "$dest" > "$out/carplay-emu-ui.conf"
            install_extra "$out/carplay-emu-ui.conf" "$dir/30-gr86-emu-ui.conf" 0644
        fi
    fi
    if test "$profile" = iap-route || test "$profile" = iap-offer || test "$profile" = iap-projection; then
        # Keep the full existing Mesa list. Add the observer only to the
        # emulator's telephone unit. The launcher and its units stay stock.
        tel=$system/tel.service.d
        debugfs -R "dump $tel/10-gr86-emulator-mesa.conf $out/tel-mesa" "$image" >> "$log" 2>&1
        mesa=$dest/lib/libglapi.so.0:$dest/lib/libgbm.so.1:$dest/lib/libEGL.so.1
        test "$(sed -n 's/^Environment=LD_PRELOAD=//p' "$out/tel-mesa")" = "$mesa"
        name=libgr86-iap-detection.so
        install_extra "$out/$name" "$dest/$name" 0644
        printf '[Service]\nEnvironment=LD_PRELOAD=%s:%s/%s\n' "$mesa" "$dest" "$name" > "$out/tel-route.conf"
        install_extra "$out/tel-route.conf" "$tel/20-gr86-iap-route.conf" 0644
    fi
    if [[ "$profile" == iap-* ]]; then
        # The broker is activated on demand. Let its Type=notify unit pull in
        # our observer, without requesting early startup of any stock unit.
        unit=gr86-iap-client.service
        install_extra "$out/gr86-iap-client" "$dest/gr86-iap-client" 0755
        install_extra "$observe/$unit" "$system/$unit" 0644
        wants=$system/iap2_service.service.wants
        if ! debugfs -R "stat $wants" "$image" 2>/dev/null | grep -q '^Inode:'; then
            debugfs -w -R "mkdir $wants" "$image" >> "$log" 2>&1
        fi
        debugfs -R "stat $wants" "$image" 2>/dev/null | grep -q 'Type: directory'
        link_unit iap2_service.service "$unit"
    elif test "$with_counts" != 1; then
        install_extra "$out/gr86-$profile" "$dest/gr86-$profile" 0755
        install_extra "$src/$unit" "$system/$unit" 0644
        link_unit carplay.service "$unit"
    fi
fi
actual=$(sha256sum "$image" | cut -d' ' -f1)
idle
printf '{"base_sha256":"%s","linux":{"file":"%s","sha256":"%s"}}\n' \
    "$hash" "$image" "$actual" > "$out/receiver.json"
mv -T -- "$out/receiver.json" "$home/$profile.json"
printf 'A14 paired %s staged %s %s\n' "$profile" "$out" "$actual"
