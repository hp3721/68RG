# Project only status fields for the TCF preparation transaction. This probe
# neither creates files under /data nor reads DHCP contents or raw logs.
(
    export LC_ALL=C SYSTEMD_PAGER=cat
    exec >>"$out" 2>/dev/null
    /usr/bin/awk -v t="$uptime_seconds" '
        $2=="/data" {
            count++
            expected=($1=="/dev/vdd" && $3=="ext4")
            rw=($4 ~ /(^|,)rw(,|$)/)
        }
        END {if (count==1) printf "GR86_DATA_MOUNT t=%s expected=%d rw=%d\n",t,expected,rw}
    ' /proc/mounts
    /bin/stat -c '%a %u %g' /data | /usr/bin/awk -v t="$uptime_seconds" '
        NF==3 && $1 ~ /^[0-7]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ {
            printf "GR86_DATA_MODE t=%s mode=%s root=%d\n",t,$1,($2==0 && $3==0)
        }'
    /bin/stat -f -c '%a %d' /data | /usr/bin/awk -v t="$uptime_seconds" '
        NF==2 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ {
            printf "GR86_DATA_SPACE t=%s blocks=%d inodes=%d\n",t,($1>0),($2>0)
        }'
    parent=0 dhcp=0 dns=0 source=0
    test -d /data/TCF && parent=1
    test -d /data/TCF/dhcp && dhcp=1
    test -d /data/TCF/dnsmasq && dns=1
    test -f /usr/etc/TCF/dhclient/dhclient.conf && source=1
    printf 'GR86_TCF_FILES t=%s parent=%d dhcp=%d dns=%d source=%d\n' \
        "$uptime_seconds" "$parent" "$dhcp" "$dns" "$source"
    /bin/systemctl show tcf_network_manager_prepared.service -p ExecStartPre --no-pager |
        /usr/bin/awk -v t="$uptime_seconds" '
            BEGIN {RS="}"; a=b=c="unknown"}
            /code=exited/ && /status=[0-9]+/ {
                v=$0; sub(/^.*status=/,"",v); sub(/[^0-9].*$/,"",v)
                if (/argv\[\]=\/bin\/rm -rf \/data\/TCF[ ;]/) a=v
                if (/argv\[\]=\/bin\/mkdir -p \/data\/TCF\/dhcp[ ;]/) b=v
                if (/argv\[\]=\/bin\/mkdir -p \/data\/TCF\/dnsmasq[ ;]/) c=v
            }
            END {printf "GR86_TCF_PRE t=%s cleanup=%s dhcp=%s dns=%s\n",t,a,b,c}'
    for unit in mount-data tcf_network_manager_prepared tcf_network_manager; do
        /bin/systemctl show "$unit.service" -p InactiveExitTimestampMonotonic \
            -p ActiveEnterTimestampMonotonic -p ExecMainStartTimestampMonotonic \
            -p ExecMainExitTimestampMonotonic --no-pager |
            /usr/bin/awk -F= -v t="$uptime_seconds" -v n="$unit" '
                $2 ~ /^[0-9]+$/ {a[$1]=$2}
                END {
                    if ("InactiveExitTimestampMonotonic" in a && "ExecMainStartTimestampMonotonic" in a)
                        printf "GR86_TCF_ORDER t=%s unit=%s activating_us=%.0f main_us=%.0f exit_us=%.0f active_us=%.0f\n",t,n,a["InactiveExitTimestampMonotonic"],a["ExecMainStartTimestampMonotonic"],a["ExecMainExitTimestampMonotonic"],a["ActiveEnterTimestampMonotonic"]
                }'
    done
) || :
