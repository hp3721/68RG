#!/bin/sh
# GR86: open SSH (5657) and ICMP ingress once. Idempotent (safe to re-run).
# Applied after firewall.service / tcf_network_manager via the unit's After=,
# so the rules land on top of the manager's chain and persist.
/usr/sbin/iptables  -C INPUT -p tcp --dport 5657 -j ACCEPT 2>/dev/null || /usr/sbin/iptables -I INPUT 1 -p tcp --dport 5657 -j ACCEPT
/usr/sbin/iptables  -C INPUT -p icmp -j ACCEPT 2>/dev/null || /usr/sbin/iptables -I INPUT 1 -p icmp -j ACCEPT
/usr/sbin/ip6tables -C INPUT -p tcp --dport 5657 -j ACCEPT 2>/dev/null || /usr/sbin/ip6tables -I INPUT 1 -p tcp --dport 5657 -j ACCEPT
