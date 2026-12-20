#!/bin/sh
# Stage the A14 QEMU display adapter into a disposable diagnostic root copy.
# The original A14 firmware image is only read as a reference.
set -eu

if [ "$#" -ne 1 ]; then
    echo 'usage: prepare.sh tmp/systemd-diag.XXXXXXXX/root-diagnostic.img' >&2
    exit 2
fi
root_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$root_dir"
image=$(realpath "$1")
case "$image" in
    "$root_dir"/tmp/systemd-diag.*/root-diagnostic.img) ;;
    *) echo 'refusing image outside disposable systemd diagnostic directory' >&2; exit 2;;
esac
test -f "$image" && test ! -L "$image"
test "$(stat -c %s "$image")" -eq 3670016000
out=$(dirname "$image")
test -f "$out/stock-root-sha256.txt"
stage="$out/graphics-stage"
test ! -e "$stage"
mkdir "$stage" "$stage/lib" "$stage/dri"
log="$out/graphics-debugfs.log"
script_dir="$root_dir/tools/graphics/stock_systemd_adapter"

sh "$script_dir/build_compositor.sh" "$stage"

mesa=tmp/graphics-deps/stage/usr/lib/x86_64-linux-gnu
for name in libLLVM-3.9.so.1 libsensors.so.4 libdrm_nouveau.so.2 \
            libdrm_radeon.so.1 libdrm_amdgpu.so.1 libelf.so.1 \
            libedit.so.2 libxml2.so.2 libEGL.so.1 libGLESv2.so.2 \
            libgbm.so.1 libglapi.so.0 libX11-xcb.so.1 libX11.so.6 \
            libxcb-dri2.so.0 libxcb-xfixes.so.0 libxcb.so.1 \
            libxcb-dri3.so.0 libxcb-present.so.0 libxcb-sync.so.1 \
            libxshmfence.so.1 libXau.so.6 libXdmcp.so.6; do
    cp -L "$mesa/$name" "$stage/lib/$name"
done
cp -L tmp/graphics-deps/stage/lib/x86_64-linux-gnu/libtinfo.so.5 "$stage/lib/"
printf '%s  %s\n' \
    b8ee88fb5b8d823e57d45e088759ba27d4a8a38934e3ad1e0618820573a856c9 \
    tmp/graphics-deps/libgl1-mesa-dri_13.0.6-1+b2_amd64.deb | sha256sum -c --status -
cp -L "$mesa/dri/swrast_dri.so" "$stage/dri/swrast_dri.so"

debugfs -R "dump /etc/xdg/weston/weston.ini $stage/stock-weston.ini" \
    "$image" > "$log" 2>&1
python3 "$script_dir/make_weston_config.py" \
    "$stage/stock-weston.ini" "$stage/weston-gr86-emulator.ini"

for directory in /opt/gr86-emulator /opt/gr86-emulator/lib \
                 /opt/gr86-emulator/dri \
                 /etc/systemd/system/weston.service.d \
                 /etc/systemd/system/adobeair.service.d; do
    if debugfs -R "stat $directory" "$image" 2>/dev/null | grep -q '^Inode:'; then
        echo "adapter directory already present: $directory" >&2
        exit 2
    fi
    debugfs -w -R "mkdir $directory" "$image" >> "$log" 2>&1
    debugfs -R "stat $directory" "$image" 2>/dev/null | grep -q '^Inode:'
done

write_file() {
    source=$1
    target=$2
    debugfs -w -R "write $source $target" "$image" >> "$log" 2>&1
    debugfs -w -R "set_inode_field $target mode 0100644" \
        "$image" >> "$log" 2>&1
    debugfs -R "stat $target" "$image" 2>/dev/null | grep -q 'Mode:  0644'
}
write_file "$stage/gr86-compositor" /opt/gr86-emulator/gr86-compositor
debugfs -w -R 'set_inode_field /opt/gr86-emulator/gr86-compositor mode 0100755' \
    "$image" >> "$log" 2>&1
debugfs -R 'stat /opt/gr86-emulator/gr86-compositor' "$image" 2>/dev/null \
    | grep -q 'Mode:  0755'
for source in "$stage/lib/"*; do
    write_file "$source" "/opt/gr86-emulator/lib/$(basename "$source")"
done
write_file "$stage/dri/swrast_dri.so" /opt/gr86-emulator/dri/swrast_dri.so
write_file "$stage/weston-gr86-emulator.ini" /etc/xdg/weston/weston-gr86-emulator.ini
write_file "$script_dir/gr86-virtual-display.service" \
    /etc/systemd/system/gr86-virtual-display.service
write_file "$script_dir/weston-dropin.conf" \
    /etc/systemd/system/weston.service.d/10-gr86-virtual-display.conf
write_file "$script_dir/adobeair-dropin.conf" \
    /etc/systemd/system/adobeair.service.d/10-gr86-software-renderer.conf

sha256sum "$stage/gr86-compositor" "$stage/weston-gr86-emulator.ini" \
    "$script_dir/gr86-virtual-display.service" "$script_dir/weston-dropin.conf" \
    "$script_dir/adobeair-dropin.conf" > "$out/graphics-stage-sha256.txt"
printf '%s\n' \
    'A14_STOCK_SYSTEMD_GRAPHICS_ADAPTER=1' \
    'ROOT_IMAGE=root-diagnostic.img' \
    'VIRTUAL_DISPLAY=gr86-virtual-display.service' \
    'WESTON=stock-binary-type-notify' \
    'AIR=stock-binary-director-swf' \
    > "$out/graphics-adapter-ready.txt"
printf 'GR86_SYSTEMD_HOME_READY=%s\n' "$image"
