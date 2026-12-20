#!/bin/sh
# Build an isolated A14 raw-root diagnostic copy. Never write the stock image.
set -eu

root_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root_dir"
stock="$root_dir/tmp/linux/rb_update_2025_GR86_HU_A_14/TG1CMM/Linux_rfs.img"
test -f "$stock"
printf '%s  %s\n' \
    c65a522e3da7c5fc62e150cbec83e3f2a51ba82932a7e310a0cafcca5e4a7f78 "$stock" \
    | sha256sum -c --status -

out=$(mktemp -d "$root_dir/tmp/systemd-diag.XXXXXXXX")
image="$out/root-diagnostic.img"
test ! -e "$image"
printf 'GR86_SYSTEMD_DIAG=%s\n' "$out"

# The only mutation target is this newly created copy within the workspace.
qemu-img convert -q -f raw -O raw -S 4096 "$stock" "$image"
test "$(stat -c %s "$image")" -eq 3670016000

debugfs -R "dump /etc/kmodule_loader_cfg/early-devices-setup.conf $out/early-stock.conf" \
    "$stock" >/dev/null 2> "$out/debugfs-read.log"
test "$(grep -c '/drm/' "$out/early-stock.conf")" -eq 2
sed '/\/drm\//d' "$out/early-stock.conf" > "$out/early-emulator.conf"

cat > "$out/early-dropin.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=/bin/kmodule_loader -c /etc/kmodule_loader_cfg/early-devices-emulator.conf
EOF

cat > "$out/diagnostic.sh" <<'EOF'
#!/bin/sh
# Emulator-only observation: stock systemd still owns all service decisions.
# Detached observation lets the stock late-services helper finish normally.
# This loop waits for systemd's own boot state, not a guessed service delay.
(
    exec </dev/null >/dev/console 2>&1
    export SYSTEMD_PAGER=cat SYSTEMD_COLORS=0 TERM=dumb
    state=starting
    count=0
    while [ "$state" = starting ] && [ "$count" -lt 180 ]; do
        state=$(/bin/systemctl is-system-running 2>/dev/null || :)
        count=$((count + 1))
        [ "$state" = starting ] && sleep 1
    done
    echo "GR86_SYSTEMD_DIAGNOSTIC_BEGIN state=$state polls=$count"
    echo '--- systemctl --failed ---'
    /bin/systemctl --failed --no-pager || :
    echo '--- critical-chain multi-user.target ---'
    /usr/bin/systemd-analyze critical-chain multi-user.target || :
    echo '--- critical-chain basic.target ---'
    /usr/bin/systemd-analyze critical-chain basic.target || :
    for unit in early-devices-setup.service weston.service service_bus_load.service \
                service_manager.service bus_proxy.service carplay.service \
                carplay_ps.service adobeair.service; do
        echo "--- unit $unit ---"
        /bin/systemctl show --no-pager "$unit" \
            -p ActiveState -p SubState -p Result -p ExecMainCode -p ExecMainStatus \
            -p MainPID -p UnitFileState || :
    done
    echo '--- weston status ---'
    /bin/systemctl status --no-pager --full weston.service || :
    echo '--- current jobs ---'
    /bin/systemctl list-jobs --no-pager || :
    echo 'GR86_SYSTEMD_DIAGNOSTIC_END'
) &
exit 0
EOF

cat > "$out/late-helper-dropin.conf" <<'EOF'
[Service]
ExecStartPost=-/bin/sh /etc/gr86-systemd-diagnostic.sh
EOF

debugfs -w -R 'mkdir /etc/systemd/system/early-devices-setup.service.d' \
    "$image" >> "$out/debugfs-write.log" 2>&1
debugfs -w -R 'mkdir /etc/systemd/system/late-services-helper.service.d' \
    "$image" >> "$out/debugfs-write.log" 2>&1
debugfs -w -R "write $out/early-emulator.conf /etc/kmodule_loader_cfg/early-devices-emulator.conf" \
    "$image" >> "$out/debugfs-write.log" 2>&1
debugfs -w -R "write $out/early-dropin.conf /etc/systemd/system/early-devices-setup.service.d/10-gr86-emulator.conf" \
    "$image" >> "$out/debugfs-write.log" 2>&1
debugfs -w -R "write $out/diagnostic.sh /etc/gr86-systemd-diagnostic.sh" \
    "$image" >> "$out/debugfs-write.log" 2>&1
debugfs -w -R "write $out/late-helper-dropin.conf /etc/systemd/system/late-services-helper.service.d/10-gr86-diagnostic.conf" \
    "$image" >> "$out/debugfs-write.log" 2>&1

for path in \
    /etc/kmodule_loader_cfg/early-devices-emulator.conf \
    /etc/systemd/system/early-devices-setup.service.d/10-gr86-emulator.conf \
    /etc/gr86-systemd-diagnostic.sh \
    /etc/systemd/system/late-services-helper.service.d/10-gr86-diagnostic.conf; do
    debugfs -R "stat $path" "$image" 2>/dev/null | grep -q '^Inode:'
done
printf '%s  %s\n' \
    c65a522e3da7c5fc62e150cbec83e3f2a51ba82932a7e310a0cafcca5e4a7f78 "$stock" \
    > "$out/stock-root-sha256.txt"
printf 'GR86_SYSTEMD_DIAG_READY=%s\n' "$image"
