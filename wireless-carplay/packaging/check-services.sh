#!/bin/sh
# Read-only. Log bounded state values, never command lines or environment.
set -eu
fail() {
    printf 'GR86_PRECHECK unit=%s check=%s\n' "$unit" "$1" >&2
    exit 2
}
check_state() {
    unit=$1
    state=$(systemctl show --all -p LoadState -p ActiveState -p Result "$unit") || fail query
    printf '%s\n' "$state" | awk -F= -v name="$unit" -v want="$2" '
      /^LoadState=/ {l++; load=$2}
      /^ActiveState=/ {a++; active=$2}
      /^Result=/ {r++; result=$2}
      END {
        if (l!=1 || a!=1 || r>1 || load !~ /^[a-z-]+$/ || active !~ /^[a-z-]+$/ ||
            result !~ /^[a-z0-9-]*$/) exit 1
        if (active==want && (load=="loaded" || (want=="inactive" && load=="not-found"))) exit 0
        printf "GR86_PRECHECK unit=%s load=%s active=%s expected=%s result=%s\n",name,load,active,want,result
        exit 2
      }' >&2 || fail state
}
for unit in gr86-ap-owner.service gr86-carplay-owner.service; do
    check_state "$unit" inactive
done
for unit in usb-setup.service ipod-player.service connectmanager.service carplay.service tel.service tcf_network_manager.service; do
    check_state "$unit" active
done
check_exec() {
    unit=$1
    state=$(systemctl show -p ActiveState -p ExecStart "$unit") || fail query
    printf '%s\n' "$state" | grep -Fxq ActiveState=active || fail state
    printf '%s\n' "$state" | grep -Fq "ExecStart={ path=$2 ; argv[]=$3 ; ignore_errors=no ;" || fail exec
}
check_exec tcf_network_manager.service /usr/bin/tcf_network_manager /usr/bin/tcf_network_manager
case "$1" in
    stock)
        check_exec tel.service /usr/bin/start_tel_service.sh /usr/bin/start_tel_service.sh
        check_exec ipod-player.service /bin/iPodPlayerCore.out "/bin/iPodPlayerCore.out -d iPodPlayerDeviceDetection"
        receiver=/bin/carplayd
        ;;
    installed)
        launcher=/usr/bin/gr86-carplay-launch.sh
        check_exec tel.service "$launcher" "$launcher tel"
        check_exec ipod-player.service "$launcher" "$launcher player"
        receiver="$launcher receiver"
        ;;
    *) exit 2 ;;
esac
check_exec carplay.service /bin/sh "/bin/sh -c $receiver 2>&1 | /usr/bin/dlt-adaptor-stdin -a CPLY -c CGST"
