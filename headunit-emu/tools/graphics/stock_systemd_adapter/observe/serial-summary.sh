# Appended only to the Linux emulator observer. No raw journal lines,
# process arguments, paths or arbitrary systemctl output go to serial.
if test -s "$out"; then
    /bin/cp "$out" "/log/gr86-state-$uptime_seconds.txt" 2>/dev/null || :
    /usr/bin/awk -v t="$uptime_seconds" '
        /^GR86_PROJECTION t=[0-9]+ factory=[01] projection=[01] distinct=[01] uart=[01]$/ { print }
        /^GR86_LINK t=[0-9]+ rx=[0-9]+ tx=[0-9]+ rx_err=[0-9]+ rx_drop=[0-9]+ tx_err=[0-9]+ tx_drop=[0-9]+$/ { print }
        /^GR86_UDP_CHECK t=[0-9]+ virtual_replies=[0-9]+$/ { print }
        /^GR86_ROUTE t=[0-9]+ mdns=[01] local=[01] default=[01]$/ { print }
        /^GR86_SDIO t=[0-9]+ functions=([0-9]+|unknown) bound=([0-9]+|unknown)$/ { print }
        /^GR86_PROJECTION_POLICY t=[0-9]+ inter=[01] wifi=[01] rtsp=[01] mdns=[01] tcp_group=[0-9]+ udp_group=[0-9]+ input_default_drops=([0-9]+|unknown)$/ { print }
        /^GR86_TCF t=[0-9]+ prepared=[01] result=(success|exit-code|signal|timeout|resources|core-dump) status=[0-9]+$/ { print }
        /^GR86_DATA_MOUNT t=[0-9]+ expected=[01] rw=[01]$/ { print }
        /^GR86_DATA_MODE t=[0-9]+ mode=[0-7]+ root=[01]$/ { print }
        /^GR86_DATA_SPACE t=[0-9]+ blocks=[01] inodes=[01]$/ { print }
        /^GR86_TCF_FILES t=[0-9]+ parent=[01] dhcp=[01] dns=[01] source=[01]$/ { print }
        /^GR86_TEL_OWNER t=[0-9]+ role=(ldattach|proc_tel) present=[01] device=([01]|unknown)$/ { print }
        /^GR86_TEL_LDISC t=[0-9]+ registered19=[01] hydra19=[01]$/ { print }
        /^GR86_TEL_NODE t=[0-9]+ mode=[0-7]+ root=[01] serial=[01]$/ { print }
        /^GR86_UNIT t=[0-9]+ name=(systemd-udevd|systemd-udev-trigger|uart_load)\.service state=(active|activating|inactive|failed|deactivating|reloading|unknown)$/ { print }
        /^GR86_TEL_PATH t=[0-9]+ observer_can_resolve=[01]$/ { print }
        /^GR86_TEL_HIF t=[0-9]+ uart_registered=([01]|unknown) requests=([0-9]+|unknown) uart_bound=([0-9]+|unknown)$/ { print }
        /^GR86_TEL_UART t=[0-9]+ tx=[0-9]+ rx=[0-9]+$/ { print }
        /^GR86_TEL_PCI t=[0-9]+ uart=[01] uart_bound=[01] sdio=[01] sdio_bound=[01]$/ { print }
        /^GR86_TEL_GPIO t=[0-9]+ control434=[01] control447=[01]$/ { print }
        /^GR86_TEL_SLOT t=[0-9]+ hosts=[0-9]+ registered=[01] claimed=[0-9]+ event_node=[01]$/ { print }
        /^GR86_TEL_SDIO_BUS t=[0-9]+ entries=([0-9]+|unknown) common=([0-9]+|unknown) functions=([0-9]+|unknown) claimed=([0-9]+|unknown)$/ { print }
        /^GR86_TEL_PROXY t=[0-9]+ (registered=[01] children=[0-9]+ has_enable=[0-9]+ bound=[0-9]+|registered=unknown children=unknown has_enable=unknown bound=unknown)$/ { print }
        /^GR86_TCF_PRE t=[0-9]+ cleanup=([0-9]+|unknown) dhcp=([0-9]+|unknown) dns=([0-9]+|unknown)$/ { print }
        /^GR86_TCF_ORDER t=[0-9]+ unit=(mount-data|tcf_network_manager_prepared|tcf_network_manager) activating_us=[0-9]+ main_us=[0-9]+ exit_us=[0-9]+ active_us=[0-9]+$/ { print }
        /^GR86_UNIT t=[0-9]+ name=(firewall|emergency_firewall|tcf_smartphone_networkmanager|tcf_network_manager|tcf_network_manager_prepared|wifi-setup|mount-data|net_adp_load)\.service state=(active|activating|inactive|failed|deactivating|reloading|unknown)$/ { print }
        /^GR86_STACK t=[0-9]+ addr_err=[0-9]+ passive=[0-9]+ tcp_err=[0-9]+ rpf=([0-9]+|unknown)$/ { print }
        /^GR86_PHONE_SERVICES t=[0-9]+ hydra=[01] ptap=[01] aaam_listen=([0-9]+|unknown) control_listen=([0-9]+|unknown) control_accepted=([0-9]+|unknown) tcp7000_v4=([0-9]+|unknown) tcp7000_v6=([0-9]+|unknown) owner=unknown client=unknown$/ { print }
        /^GR86_PROJECTION_PORTS t=[0-9]+ tcp5001_v4=([0-9]+|unknown) tcp5001_v6=([0-9]+|unknown) tcp6030_v4=([0-9]+|unknown) tcp6030_v6=([0-9]+|unknown) udp6020_v4=([0-9]+|unknown) udp6020_v6=([0-9]+|unknown)$/ { print }
        /^GR86_MEDIA_ESTABLISHED t=[0-9]+ tcp7000_v4=([0-9]+|unknown) tcp7000_v6=([0-9]+|unknown) tcp5001_v4=([0-9]+|unknown) tcp5001_v6=([0-9]+|unknown) tcp6030_v4=([0-9]+|unknown) tcp6030_v6=([0-9]+|unknown)$/ { print }
        /^GR86_USB_SUMMARY uptime=[0-9]+ sysok=[01] mountsok=[01] interfaces=[0-9]+ disks=[0-9]+ partitions=[0-9]+ mounted=[0-9]+ readonly=[0-9]+ visible=[0-9]+ source=[01] sink=[01] distinct=[01]$/ { print }
        /^GR86_USB_STOCK uptime=[0-9]+ sysok=[01] mountsok=[01] interfaces=[0-9]+ disks=[0-9]+ partitions=[0-9]+ mounted=[0-9]+ readonly=[0-9]+ visible=[0-9]+ tntfs=[0-9]+ ntfs=[0-9]+ fuseblk=[0-9]+ vfat=[0-9]+ tntfs_supported=([01]|unknown) tntfs_loaded=([01]|unknown) dirs=[0-9]+ files=[0-9]+ sizes=[0-9]+ source=[01] sink=[01] distinct=[01]$/ { print }
        /^GR86_UNIT t=[0-9]+ name=(iap2_service|ipod-player|mdnsresponder|carplayroutingadapter|cplay-hostapd|cplay-dhcpd|gr86-projection-link)\.service state=(active|activating|inactive|failed|deactivating|reloading|unknown)$/ { print }
        /^UNIT=/ { unit = ""; egl = "" }
        /^UNIT=(system_setting_service|vrh|tel)\.service$/ { egl = substr($0,6) }
        egl && /^GR86_EGL provider=(unknown|factory|mesa|mixed)$/ {
            print "GR86_EGL t=" t " name=" egl " " $2
        }
        /^UNIT=(weston|gr86-virtual-display|adobeair|ViewManager|prcm|exfm|carplay|carplay_ps|bus_proxy|ShortcutService|modemediator|tel|system_setting_service|service_manager)\.service$/ {
            unit = substr($0,6)
        }
        unit && /^IsActive=(active|inactive|failed|activating|deactivating|reloading|unknown)$/ {
            print "GR86_UNIT t=" t " name=" unit " state=" substr($0,10)
        }
        /^GR86_SCENE status=(ok|no_socket|no_tool|query_failed|no_known_screen)$/ {
            print "GR86_DISPLAY t=" t " " $2
        }
        /^GR86_SCENE screen=[0-2] layer=(3|30) surface=4097 visible=[01]$/ {
            print "GR86_DISPLAY t=" t " " $2 " " $3 " " $4 " " $5
        }
    ' "$out" > /dev/ttyS0 2>/dev/null || :
    /bin/rm -f "$out"
fi
