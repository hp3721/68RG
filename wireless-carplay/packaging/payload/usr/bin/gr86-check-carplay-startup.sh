#!/bin/sh
# Print the process identities only after validating all required services.
# The caller compares snapshots across the station control interval.
set -eu
fail() {
    echo "CarPlay startup check failed ($1). No AP request." >&2
    exit 2
}
[ "$(cat /sys/bus/usb/devices/usb1/bDeviceClass)" = 09 ] || fail usb1
[ "$(cat /sys/bus/usb/devices/1-1/bDeviceClass)" = 09 ] || fail hub
case "$(readlink /sys/bus/usb/devices/1-1:1.0/driver)" in
    */hub) ;;
    *) fail hub_driver ;;
esac
units="usb-setup.service dwc3-setup.service ipod-player.service connectmanager.service carplay_ps.service iap2_service.service tel.service tcf_smartphone_networkmanager.service"
raw=$(systemctl show --all -p Id -p LoadState -p ActiveState -p SubState -p Result -p MainPID -p ExecMainStartTimestampMonotonic $units) || fail systemctl
snapshot=$(printf '%s\n' "$raw" | awk -v want="$units" '
 BEGIN {count=split(want,unit," "); for(i=1;i<=count;i++) pos[unit[i]]=i; FS="="}
 function finish(    id,i) {
    if(!fields) return
    id=a["Id"]; i=pos[id]
    if(!i || seen[id]++ || a["LoadState"]!="loaded" || a["ActiveState"]!="active" ||
       a["Result"]!="success" || a["ExecMainStartTimestampMonotonic"]!~/^[1-9][0-9]*$/ ||
       (i<=2 ? a["SubState"]!="exited" : (a["SubState"]!="running" || a["MainPID"]!~/^[1-9][0-9]*$/))) {
       print "Missing or unhealthy startup unit " id >"/dev/stderr"; bad=1
    }
    row[i]=id " " a["MainPID"] " " a["ExecMainStartTimestampMonotonic"]
    for(k in a)delete a[k]
    fields=0
 }
 /^$/ {finish(); next}
 {if($1 in a)bad=1; a[$1]=$2; fields++}
 END {
    finish()
    for(i=1;i<=count;i++) if(!(unit[i] in seen))bad=1
    if(bad)exit 2
    for(i=1;i<=count;i++)print row[i]
 }') || fail services
set -- $(printf '%s\n' "$snapshot" | awk '$1=="tcf_smartphone_networkmanager.service"{print $2,$3}')
[ "$#" = 2 ] || fail SPNM_identity
/usr/bin/gr86-spnm-ready "$1" "$2" || fail SPNM_activation
printf '%s\n' "$snapshot"
