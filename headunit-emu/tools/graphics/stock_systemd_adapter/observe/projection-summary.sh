# Appended only to the private projection profile. No command lines, packets,
# process IDs, device identifiers or arbitrary guest data are published.
(
    export LC_ALL=C
    exec >>"$out" 2>/dev/null
    link_ok() {
        test "$(/bin/cat "/sys/class/net/$1/address")" = "$2" &&
        /sbin/ip -4 addr show dev "$1" |
            /usr/bin/awk -v addr="$3" '$1=="inet" && $2==addr {ok=1} END {exit !ok}'
    }
    factory=0
    projection=0
    independent=0
    serial=0
    link_ok eth_inter a0:b0:c0:d0:e0:f1 172.16.21.3/24 && factory=1
    link_ok wlan0 02:47:52:38:36:01 192.0.2.1/24 && projection=1
    if test "$projection" = 1 && test "$factory" = 1; then
        a=$(/bin/cat /sys/class/net/eth_inter/ifindex)
        b=$(/bin/cat /sys/class/net/wlan0/ifindex)
        test -n "$a" && test -n "$b" && test "$a" != "$b" && independent=1
    fi
    if test -c /dev/ttyS1 && test -r /proc/tty/driver/serial &&
        /usr/bin/awk '$1=="1:" && $2=="uart:16550A" {ok=1} END {exit !ok}' /proc/tty/driver/serial
    then serial=1; fi
    printf 'GR86_PROJECTION t=%s factory=%d projection=%d distinct=%d uart=%d\n' \
        "$uptime_seconds" "$factory" "$projection" "$independent" "$serial"
    # Loading a module or creating /dev/ptap alone does not establish
    # that an SDIO function was enumerated, let alone claimed by a driver.
    if test -r /sys/bus/sdio/devices && test -x /sys/bus/sdio/devices; then
        functions=0 bound=0
        for function_path in /sys/bus/sdio/devices/*; do
            test -d "$function_path" || continue
            functions=$((functions + 1))
            if test -d "$function_path/driver"; then bound=$((bound + 1)); fi
        done
        printf 'GR86_SDIO t=%s functions=%d bound=%d\n' "$uptime_seconds" "$functions" "$bound"
    else
        printf 'GR86_SDIO t=%s functions=unknown bound=unknown\n' "$uptime_seconds"
    fi
    # Only device counters, membership and route presence. The address layout
    # below is /proc/net's little-endian representation on the A14 x86 guest.
    if test "$projection" = 1; then
        /usr/bin/awk -v t="$uptime_seconds" '
            $1=="wlan0:" && NF>=17 {
                for (i=2;i<=17;i++) if ($i !~ /^[0-9]+$/) exit
                printf "GR86_LINK t=%s rx=%s tx=%s rx_err=%s rx_drop=%s tx_err=%s tx_drop=%s\n",t,$3,$11,$4,$5,$12,$13
            }' /proc/net/dev
        /usr/bin/awk -v t="$uptime_seconds" '
            FILENAME=="/proc/net/igmp" {
                if ($1=="Idx") igmp=1
                if ($3==":") in_wlan=($2=="wlan0")
                if (in_wlan && toupper($1)=="FB0000E0" && $2+0>0) joined=1
                next
            }
            $1=="Iface" {routes=1}
            $1=="wlan0" && $2=="00000000" && $8=="00000000" {def=1}
            $1=="wlan0" && toupper($2)=="000200C0" && toupper($8)=="00FFFFFF" {localnet=1}
            END {
                if (igmp && routes) printf "GR86_ROUTE t=%s mdns=%d local=%d default=%d\n",t,joined,localnet,def
            }' /proc/net/igmp /proc/net/route
        # IP/TCP counters are for all Linux interfaces, not a packet trace.
        /usr/bin/awk -v t="$uptime_seconds" '
            $1=="Ip:" || $1=="Tcp:" || $1=="TcpExt:" {
                for (i=2;i<=NF;i++) {
                    if ($i ~ /^[a-zA-Z]/) field[$1,i]=$i
                    else if ($i ~ /^[0-9]+$/) n[field[$1,i]]=$i
                }
            }
            END {
                if ("InAddrErrors" in n && "PassiveOpens" in n && "InErrs" in n)
                    printf "GR86_STACK t=%s addr_err=%s passive=%s tcp_err=%s rpf=%s\n",t,n["InAddrErrors"],n["PassiveOpens"],n["InErrs"],("IPReversePathFilter" in n ? n["IPReversePathFilter"] : "unknown")
            }' /proc/net/snmp /proc/net/netstat
    fi
    # Count only existing projection-related dispositions on the local test
    # guest. Never save rules or change packet handling. No record means unknown.
    if test -r /proc/net/ip_tables_names && /usr/bin/awk '$1=="filter" {ok=1} END {exit !ok}' /proc/net/ip_tables_names; then
        check_port=none
        if test -f /run/gr86-clock-port; then read -r check_port </run/gr86-clock-port || check_port=none; fi
        /usr/sbin/iptables-save -c -t filter | /usr/bin/awk -v t="$uptime_seconds" -v cp="$check_port" '
            $1==":INPUT" && $3 ~ /^\[[0-9]+:[0-9]+\]$/ {
                split(substr($3,2),a,":"); drops=($2=="DROP" ? a[1] : "unknown"); have=1
            }
            $1 ~ /^\[[0-9]+:[0-9]+\]$/ && $2=="-A" && $3=="INPUT" {
                split(substr($1,2),a,":")
                if ($0 ~ / -i eth_inter /) inter=1
                if ($0 ~ / -i eth_wifi /) wifi=1
                if ($0 !~ / -i (wlan[+0]|cplay[+0]) / || $0 !~ / -j ACCEPT( |$)/) next
                if ($0 ~ / -p tcp / && $0 ~ /[ ,]7000[ ,]/) { rtsp=1; tcp+=a[1] }
                if ($0 ~ / -p udp / && $0 ~ /[ ,]5353[ ,]/) { mdns=1; udp+=a[1] }
                if ($0 ~ / -p udp / && cp ~ /^[0-9]+$/ && index($0, " --sport " cp " ")) { check=1; replies+=a[1] }
            }
            $1=="COMMIT" && have {
                if (check) printf "GR86_UDP_CHECK t=%s virtual_replies=%d\n",t,replies
                printf "GR86_PROJECTION_POLICY t=%s inter=%d wifi=%d rtsp=%d mdns=%d tcp_group=%d udp_group=%d input_default_drops=%s\n",t,inter,wifi,rtsp,mdns,tcp,udp,drops
            }'
    fi
    # Report only status names and directory existence for the Denso TCF
    # preparation step. Never read a DHCP configuration or lease.
    prepared=0
    test -d /data/TCF/dhcp && test -d /data/TCF/dnsmasq && test -f /data/TCF/dhcp/dhclient.conf && prepared=1
    /bin/systemctl show tcf_network_manager_prepared.service -p ExecMainStatus -p Result |
        /usr/bin/awk -F= -v t="$uptime_seconds" -v p="$prepared" '
            $1=="Result" && $2 ~ /^(success|exit-code|signal|timeout|resources|core-dump)$/ {r=$2}
            $1=="ExecMainStatus" && $2 ~ /^[0-9]+$/ {s=$2; have=1}
            END {if (r!="" && have) printf "GR86_TCF t=%s prepared=%d result=%s status=%s\n",t,p,r,s}'
    for role in iap2_service ipod-player mdnsresponder carplayroutingadapter cplay-hostapd cplay-dhcpd gr86-projection-link firewall emergency_firewall tcf_smartphone_networkmanager tcf_network_manager tcf_network_manager_prepared wifi-setup mount-data net_adp_load; do
        state=$(/bin/systemctl is-active "$role.service") || :
        case "$state" in active|activating|inactive|failed|deactivating|reloading) ;; *) state=unknown ;; esac
        printf 'GR86_UNIT t=%s name=%s.service state=%s\n' "$uptime_seconds" "$role" "$state"
    done
) || :
