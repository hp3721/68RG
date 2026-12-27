#!/bin/sh
# The extracted package must be in a trusted, root-only staging directory.
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
unset LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH
stage=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
cd "$stage"
action=${1:-check}
case "$action" in
    check | install | disable | uninstall) ;;
    *)
        echo 'Use check, install, disable or uninstall' >&2
        exit 2
        ;;
esac
fail() {
    echo "CarPlay precheck failed: $*" >&2
    exit 2
}
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
trusted() {
    path=$1
    while [ "$path" != / ]; do
        [ ! -L "$path" ] || fail "symlink $path"
        if [ -e "$path" ]; then [ "$(stat -c %u "$path")" = 0 ] || fail "owner $path"; fi
        path=$(dirname "$path")
    done
}
[ "$(id -u)" = 0 ] || fail root
sha256sum -c STAGE.sha256 >/dev/null || fail package
(cd payload && sha256sum -c ../INSTALL.sha256 >/dev/null) || fail payload
[ "$(tr ' ' '\n' </proc/cmdline | sed -n 's/^root=//p')" = /dev/vda ] || fail slot
awk '$2=="/"&&$3=="ext4"&&$4~/(^|,)ro(,|$)/{r=1}
     $2=="/data"&&$3=="ext4"&&$4~/(^|,)rw(,|$)/{d=1}
     $2=="/run"&&$3=="tmpfs"{t=1} END{exit !(r&&d&&t)}' /proc/mounts || fail mounts
state=/data/gr86-carplay
disabled=$state/disabled
trusted "$state"
trusted /run/gr86-carplay
if [ -e "$state" ]; then
    [ -d "$state" ] && [ "$(stat -c %a "$state")" = 700 ] || fail "$state"
fi
settings=/data/gr86-wireless-settings
if ! absent "$settings"; then
    [ ! -L "$settings" ] && [ -d "$settings" ] &&
        [ "$(stat -c %u:%g:%a "$settings")" = 7000:7000:700 ] || fail settings
fi
for marker in /data/gr86-simple-ap/persistent-enable /data/gr86-simple-ap/dev-override; do
    absent "$marker" || fail "$marker"
done
# Install only on empty destinations. Removal requires this exact package.
case "$action" in
    check | install) layout=stock ;;
    disable | uninstall)
        layout=installed
        (cd / && sha256sum -c "$stage/INSTALL.sha256" >/dev/null) || fail "use the installed package"
        ;;
esac
while read -r mode rel; do
    trusted "/$rel"
    if [ "$layout" = stock ]; then
        absent "/$rel" || fail "existing /$rel"
    else
        [ -f "/$rel" ] && [ "$(stat -c %u:%g:%a:%h "/$rel")" = "0:0:$mode:1" ] || fail "$rel"
    fi
done <MODES.tsv
while read -r link target; do
    trusted "$(dirname "/$link")"
    if [ "$layout" = stock ]; then
        absent "/$link" || fail "existing /$link"
    else
        [ "$(readlink "/$link")" = "$target" ] || fail "$link"
    fi
done <LINKS.tsv
if [ "$action" = disable ]; then
    absent "$disabled" || fail "already disabled"
    if absent "$state"; then mkdir -m 0700 "$state"; fi
    (
        set -C
        cat /usr/share/wireless-carplay/binding >"$disabled"
    )
    sync
    echo 'Wireless will be disabled after a manual restart.'
    exit 0
fi
absent /run/gr86-carplay/active || fail "active boot"
if [ "$action" = uninstall ]; then
    trusted "$disabled"
    [ -f "$disabled" ] && [ "$(cat "$disabled")" = "$(cat /usr/share/wireless-carplay/binding)" ] || fail "disable and restart first"
else
    absent "$disabled" || fail disabled
fi
sh payload/usr/bin/gr86-verify-abi.sh || fail firmware
sh check-stock.sh "$layout" || fail services
if [ "$action" = uninstall ]; then
    set --
    while read -r mode rel; do set -- "$@" "/$rel"; done <MODES.tsv
    sh check-no-holder.sh "$@" || fail "file in use"
    sh check-services.sh "$layout" || fail services
fi
echo "Preflight passed ($layout)"
[ "$action" != check ] || exit 0

# Preserve originals in tmpfs until post-verification. Publish drop-ins last,
# remove them first. The stock files are never replaced.
work=/run/gr86-carplay-install.lock
mkdir "$work" || fail busy
temp=
writable=no
committed=no
finish() {
    rc=$?
    trap - EXIT
    set +e
    if [ "$writable" = yes ]; then
        [ -z "$temp" ] || rm -f "$temp"
        if [ "$committed" != yes ]; then
            while read -r rel; do
                if [ -f "$work/$rel" ]; then
                    cp -p "$work/$rel" "/$rel" || rc=2
                else rm -f "/$rel" || rc=2; fi
            done <"$work/changed"
            while read -r link target; do
                if [ "$action" = install ]; then
                    rm -f "/$link"
                elif absent "/$link"; then ln -s "$target" "/$link"; fi
            done <LINKS.tsv
        fi
        sync
        mount -o remount,ro / || rc=2
        awk '$2=="/"&&$4~/(^|,)ro(,|$)/{ok=1}END{exit !ok}' /proc/mounts || rc=2
    fi
    rm -rf /run/gr86-carplay-install.lock
    exit "$rc"
}
trap finish EXIT
trap 'exit 2' HUP INT TERM
: >"$work/changed"
for group in usr etc; do
    awk -v group="$group" 'index($2,group "/")==1' MODES.tsv >"$work/$group.list"
done
if [ "$action" = uninstall ]; then
    cat "$work/etc.list" "$work/usr.list" >"$work/order"
else cat "$work/usr.list" "$work/etc.list" >"$work/order"; fi
if [ "$action" = uninstall ]; then
    while read -r mode rel; do
        mkdir -p "$work/$(dirname "$rel")"
        cp -p "/$rel" "$work/$rel"
    done <MODES.tsv
    (cd "$work" && sha256sum -c "$stage/INSTALL.sha256" >/dev/null)
fi
mount -o remount,rw /
writable=yes
if [ "$action" = uninstall ]; then
    while read -r link target; do rm "/$link"; done <LINKS.tsv
fi
while read -r mode rel; do
    target=/$rel
    if [ "$action" = uninstall ]; then
        echo "$rel" >>"$work/changed"
        rm "$target"
        continue
    fi
    absent "$target" || fail "existing $target"
    dir=$(dirname "$target")
    [ -d "$dir" ] || install -d -m 0755 "$dir"
    temp=$(mktemp "$dir/.carplay.XXXXXXXX")
    cp "payload/$rel" "$temp"
    chown 0:0 "$temp"
    chmod "$mode" "$temp"
    echo "$rel" >>"$work/changed"
    mv -f "$temp" "$target"
    temp=
done <"$work/order"
if [ "$action" = install ]; then
    while read -r link target; do
        if absent "/$link"; then
            dir=$(dirname "/$link")
            [ -d "$dir" ] || install -d -m 0755 "$dir"
            ln -s "$target" "/$link"
        fi
        [ "$(readlink "/$link")" = "$target" ] || exit 2
    done <LINKS.tsv
    (cd / && sha256sum -c "$stage/INSTALL.sha256" >/dev/null)
else
    while read -r mode rel; do absent "/$rel" || exit 2; done <MODES.tsv
    rm "$disabled"
fi
committed=yes
echo "Completed $action. Restart manually."
