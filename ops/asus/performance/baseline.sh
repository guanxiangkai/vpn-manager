#!/bin/sh
# No credentials, user queries, peers or subscription data.
set -u
uptime
grep -E '^(MemAvailable|SwapTotal|SwapFree|Dirty|Writeback|Cached):' /proc/meminfo
grep -E '^(pswpin|pswpout|pgmajfault) ' /proc/vmstat
cat /proc/swaps
df -k /jffs /koolshare /tmp/mnt/AXAPPS
grep -E ' /jffs( |/\.koolshare )| /tmp/mnt/AXAPPS ' /proc/mounts
for k in ctf_disable fc_disable runner_disable qos_enable usb_idle_enable wl0_chanspec wl1_chanspec; do
 printf '%s=%s\n' "$k" "$(nvram get "$k")"
done
grep -E '^cache-size=|^no-negcache' /etc/dnsmasq.conf
grep -Ec '^(address=|addn-hosts=)' /etc/dnsmasq.conf
grep -E '^ *cache-(algorithm|size):' /koolshare/mc3/yaml_use/AX_AUTO.yaml
for cmd in swapon swapoff mkswap nice; do which "$cmd"; done
