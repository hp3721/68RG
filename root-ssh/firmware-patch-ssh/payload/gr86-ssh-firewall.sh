#!/bin/sh
# GR86: keep SSH (5657) and ICMP open on all interfaces, surviving runtime
# firewall reloads applied by tcf_network_manager (libiptc binary blob).
while true; do
  /usr/sbin/iptables -C INPUT -p tcp --dport 5657 -j ACCEPT 2>/dev/null ||     /usr/sbin/iptables -I INPUT 1 -p tcp --dport 5657 -j ACCEPT
  /usr/sbin/iptables -C INPUT -p icmp -j ACCEPT 2>/dev/null ||     /usr/sbin/iptables -I INPUT 1 -p icmp -j ACCEPT
  /usr/sbin/ip6tables -C INPUT -p tcp --dport 5657 -j ACCEPT 2>/dev/null ||     /usr/sbin/ip6tables -I INPUT 1 -p tcp --dport 5657 -j ACCEPT
  sleep 15
done
