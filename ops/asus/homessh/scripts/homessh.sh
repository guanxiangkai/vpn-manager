#!/bin/sh
set -eu
PATH=/usr/sbin:/sbin:/usr/bin:/bin
export PATH
ip -4 addr show tun11 | grep -q 'inet 10.77.49.2/29'
[ "$(nvram get lan_ipaddr)" = 192.168.50.1 ]
[ "$(nvram get sshd_enable)" = 1 ]
[ "$(nvram get sshd_pass)" = 0 ]
pidof dropbear >/dev/null
iptables -C INPUT -i tun11 -s 10.77.49.1 -d 192.168.50.1 -p tcp --dport 8443 -j ACCEPT
set -- -i tun11 -s 10.77.49.1 -d 192.168.50.1 -p tcp --dport 22 -j ACCEPT
if iptables -C INPUT "$@" 2>/dev/null; then echo "Home SSH rule already exists"; exit 0; fi
nohup sh -c 'sleep 300; iptables -D INPUT "$@"' guard "$@" </dev/null >/dev/null 2>&1 &
watch=$!
sleep 1
kill -0 "$watch"
iptables -I INPUT 1 "$@"
iptables -C INPUT "$@"
echo "Home SSH trial active on tun11 for 300s, key-only"
