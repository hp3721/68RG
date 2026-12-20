#!/bin/sh
# Opt-in emulator-only counters for the A14 WCM library. No arguments,
# return values, caller registers or messages are collected. The private
# trace instance stays stopped. Only the aggregate kernel profile is read.
set -fu
umask 077
exec 2>/dev/null
lib=/usr/lib64/libwcm.so
pin=66a79069db2eadada3e5646a5fba23eff1d34a8472cad85bbaa02968f6822b9c
manager=/usr/lib64/libwccm.so
manager_pin=0e67e6943a6e8ce239e120b831b9c2d1b48797b2562b8b15d46841cc598f784c
group=gr86_sdp
iap_group=gr86_iap_path
# The staged profile supplies field, library, file offset and SHA-256.
# These entries count calls across all processes mapping each library.
iap_points=''
state=/run/gr86-sdp-counts
# The stage verifies each entry against the dynamic symbol table and the
# single executable segment in this exact emulator image.
points='
start 39c060 sdp_start
incoming 388820 CID_FsmConnectInd
allowed 3889f0 CID_FsmSmAccessCfmOk
server 39fb10 SDS_Auto_Connect_Indication
server_cfm 39ee90 SDS_Auto_Connect_Confirm
gap 27ff50 wcm_gap_cfm_cm_sdc_open_req
request 39d590 SDC_Open_Search_Request
config_in 389420 CID_FsmConfigInd
config_cfm 389720 CID_FsmConfigCfm
configured 389b60 CID_FsmConfigOk
confirm 39d0b0 SDC_Auto_Connect_Confirm
opened 39e080 sdc_fn_connect_cfm_pos
failed 39e7c0 sdc_fn_connect_cfm_neg
notify 39c6c0 Send_SDC_opensearch_Cfm
search 36e300 sdc_service_search_req
attributes 36e410 sdc_service_search_attribute_req
dispatch 39d430 SDC_Search_Attribute_Request
build 39ddc0 sdc_fn_search_attrib_req_open
submit 36d3f0 L2CA_DataWriteReqEx
written 39d180 SDC_Datawrite_Confirm
close 39e870 sdc_fn_close_search_req
response 39f910 sds_fn_connection_rsp
auto_reply 36cd50 L2CA_AutoConnectRsp
conn_reply 36d170 L2CA_ConnectRsp
result_ok 388930 CID_FsmConnectRspOk
result_no 388990 CID_FsmConnectRspNok
config_out 388ba0 CID_FsmConfigReq
signals 392be0 SIGH_SignalSend
queued 38aeb0 CH_DataSendQueued
credit_check 3715f0 dm_amp_getdatacredits
shim_tx 3a4fc0 CsrBtHcishimAclDataReq
hci_tx 3f2e50 CsrHciAclDataReqHandler
hci_done 375340 dm_hci_handle_completed_packets
chan_done 38b910 CH_CompletedPackets
reserve 371720 dm_amp_reserve_credit
header 3f36a0 CsrHciInsertAclHeader
iap_submit 2ab9f0 wcm_iap_Req_Iap_Connect
iap_indication 2ae0d0 wcm_iap_Spp_Connect_Ind
'
manager_points='
tel_update 0f73e0 BTCM_devctr_update_tel_connect
coop_activate 1296b0 BTCM_commprop_ActivateProcess
coop_reply 1288a0 BTCM_commprop_RcvRepActProc_SPC
apple_check 123bf0 BTCM_apdev_ctrl_chk_update_dev_conn
iap_control 12a440 BTCM_commprop_iap_ctrl_exe
coop_request 129ca0 btcm_commprop_SmartphoneCoopReq
iap_plan 129aa0 btcm_commprop_ActProc_iAP
iap_request 13c4e0 btmc_req_iap_connect
'
test "$#" -eq 1 || exit 2
mode=$1
names=
set -- $points $manager_points
while test "$#" -gt 0; do
    names="$names $1"
    shift 3
done
iap_names=
set -- $iap_points
while test "$#" -gt 0; do
    iap_names="$iap_names $1"
    shift 4
done

# Restrict this profile to the synthetic controller boots.
case " $(/bin/cat /proc/cmdline) " in
    *" gr86.phone_"*) exit 1 ;;
    *" gr86.controller_fixture=1 "*|*" gr86.bench_compare=1 "*) ;;
    *) exit 1 ;;
esac
test -d /opt/gr86-emulator || exit 1
trace=/sys/kernel/tracing
if test ! -e "$trace/uprobe_profile" && test -e /sys/kernel/debug/tracing/uprobe_profile; then
    trace=/sys/kernel/debug/tracing
fi
instance=$trace/instances/$group

mark() { printf 'GR86_SDP_OBSERVER state=%s\n' "$1"; }
cleanup() {
    test -d "$state" || return 0
    /bin/rm -f "$state/ready" || return 1
    iap_error=0
    if test -f "$state/instance"; then
        for name in $iap_names; do
            event=gr86_path_$name
            test -f "$state/$event" && test -e "$instance/events/$iap_group/$event/enable" || continue
            printf '0\n' > "$instance/events/$iap_group/$event/enable" || iap_error=1
        done
        if test -e "$instance/events/$group/enable"; then
            printf '0\n' > "$instance/events/$group/enable" || return 1
        fi
        if test -d "$instance"; then /bin/rmdir "$instance" || return 1; fi
        /bin/rm -f "$state/instance" || return 1
    fi
    # Only unregister events created by this single-use service.
    for name in $names; do
        test -f "$state/$name" || continue
        if test -e "$trace/events/$group/gr86_$name"; then
            printf '%s:%s/%s\n' '-' "$group" "gr86_$name" >> "$trace/uprobe_events" || return 1
        fi
        /bin/rm -f "$state/$name" || return 1
    done
    for name in $iap_names; do
        event=gr86_path_$name
        test -f "$state/$event" || continue
        if test -e "$trace/events/$iap_group/$event"; then
            printf '%s:%s/%s\n' '-' "$iap_group" "$event" >> "$trace/uprobe_events" || {
                iap_error=1
                continue
            }
        fi
        /bin/rm -f "$state/$event" || iap_error=1
    done
    test "$iap_error" = 0 || return 1
    if test -f "$state/mounted"; then
        /bin/umount "$trace" || return 1
        /bin/rm -f "$state/mounted" || return 1
    fi
    /bin/rmdir "$state"
}
failed() { mark "$1"; cleanup || mark cleanup_unknown; exit 1; }

define_points() {
    object=$1
    shift
    while test "$#" -gt 0; do
        : > "$state/$1"
        printf 'p:%s/gr86_%s %s:0x%s\n' "$group" "$1" "$object" "$2" >> "$trace/uprobe_events" || failed define
        shift 3
    done
}

arm_iap() {
    # This group is optional. Enable entries individually on the already
    # stopped instance so one unsupported target cannot disable SDP.
    test ! -e "$trace/events/$iap_group" || return 0
    set -- $iap_points
    while test "$#" -gt 0; do
        event=gr86_path_$1
        object=$2
        offset=$3
        expected=$4
        shift 4
        test "$object" != - && test -f "$object" && test ! -L "$object" &&
        test "$(/usr/bin/sha256sum "$object")" = "$expected  $object" || continue
        printf '' > "$state/$event" || continue
        if ! printf 'p:%s/%s %s:0x%s\n' "$iap_group" "$event" "$object" "$offset" >> "$trace/uprobe_events"; then
            /bin/rm -f "$state/$event"
            continue
        fi
        printf '1\n' > "$instance/events/$iap_group/$event/enable" || continue
    done
}

arm() {
    test "$(/usr/bin/sha256sum "$lib")" = "$pin  $lib" &&
    test "$(/usr/bin/sha256sum "$manager")" = "$manager_pin  $manager" || { mark wrong_image; exit 1; }
    /bin/mkdir "$state" || { mark unavailable; exit 1; }
    trap 'failed interrupted' HUP INT TERM
    if test ! -e "$trace/uprobe_profile"; then
        /bin/mount -t tracefs -o nosuid,nodev,noexec tracefs "$trace" || failed tracefs
        : > "$state/mounted"
    fi
    test -w "$trace/uprobe_events" && test -r "$trace/uprobe_profile" || failed unavailable
    test ! -e "$trace/events/$group" || failed busy
    /bin/mkdir "$instance" || failed instance
    : > "$state/instance"
    printf '0\n' > "$instance/tracing_on" || failed recording
    test "$(/bin/cat "$instance/tracing_on")" = 0 || failed recording
    define_points "$lib" $points
    define_points "$manager" $manager_points
    printf '1\n' > "$instance/events/$group/enable" || failed enable
    test "$(/bin/cat "$instance/events/$group/enable")" = 1 || failed enable
    arm_iap || :
    : > "$state/ready"
    trap - HUP INT TERM
    mark ready
}

sample() {
    test -f "$state/ready" &&
    test "$(/bin/cat "$instance/tracing_on")" = 0 &&
    test "$(/bin/cat "$instance/events/$group/enable")" = 1 || { mark inactive; return 1; }
    iap_sources=
    set -- $iap_points
    while test "$#" -gt 0; do
        event=gr86_path_$1
        if test "$2" != - && test -f "$state/$event" &&
           test "$(/bin/cat "$instance/events/$iap_group/$event/enable")" = 1; then
            iap_sources="$iap_sources $1 $2"
        fi
        shift 4
    done
    /usr/bin/awk -v lib="$lib" -v manager="$manager" -v names="$names" \
            -v iap_names="$iap_names" -v iap_sources="$iap_sources" '
        NR==FNR {
            if ($1 !~ /^[0-9]+[.][0-9]+$/) exit 1
            t=int($1)
            count=split(names, keys, " ")
            fields=split(iap_names, labels, " ")
            n=split(iap_sources, pairs, " ")
            for (i=1;i<n;i+=2) paths["gr86_path_" pairs[i]]=pairs[i+1]
            next
        }
        $2 in paths {
            path_seen[$2]++
            if (NF==3 && $1==paths[$2] && $3~/^[0-9]+$/ && length($3)<=10) path_hits[$2]=$3
        }
        $1==lib || $1==manager {
            seen[$2]++
            if (NF==3 && $3~/^[0-9]+$/ && length($3)<=10) { hits[$2]=$3; source[$2]=$1 }
        }
        END {
            if (!count) exit 1
            row=sprintf("GR86_SDP_COUNTS t=%d",t)
            path=lib
            for (i=1;i<=count;i++) {
                k="gr86_" keys[i]
                if (keys[i]=="tel_update") path=manager
                if (seen[k]!=1 || !(k in hits) || source[k]!=path) exit 1
                if (keys[i]=="iap_submit") { sdp=row; row=sprintf("GR86_COOP_COUNTS t=%d",t) }
                row=row " " keys[i] "=" hits[k]
            }
            if (!sdp) exit 1
            print sdp
            print row
            if (fields) {
                row=sprintf("GR86_IAP_PATH t=%d scope=library_global",t)
                for (i=1;i<=fields;i++) {
                    k="gr86_path_" labels[i]
                    v=(path_seen[k]==1 && (k in path_hits)) ? path_hits[k] : "unknown"
                    row=row " " labels[i] "=" v
                }
                print row
            }
        }
    ' /proc/uptime "$trace/uprobe_profile" || mark unknown
}

case "$mode" in
    arm) arm ;;
    sample) sample ;;
    stop) cleanup || mark cleanup_unknown ;;
    *) exit 2 ;;
esac
