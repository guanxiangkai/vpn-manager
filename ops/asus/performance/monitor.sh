#!/bin/sh
set -eu
umask 077
cd /tmp/ax-codex
exec 8>monitor.lock
flock -n 8 || exit 0
# Sample two independent destinations. Loss may include ICMP rate limiting.
probe(){
 ping -c 3 -W 2 "$1" 2>/dev/null | awk '
 /time[=<]/{split($0,a,/time[=<]/);sum+=a[2];n++}
 END{printf "%d %.2f",3-n,n?sum/n:-1}'
}
ts=$(date +%s)
a=$(probe 223.5.5.5)
b=$(probe 119.29.29.29)
http=$(curl -q -s --max-time 6 -o /dev/null -w '%{http_code} %{time_namelookup} %{time_starttransfer}' https://www.baidu.com/ || :)
mem=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)
swap=$(awk '/^SwapTotal:/{v=$2}/^SwapFree:/{print v-$2}' /proc/meminfo)
load=$(cut -d' ' -f1 /proc/loadavg)
cpu=$(awk 'NR==1{print $2,$3,$4,$5,$6,$7,$8}' /proc/stat)
echo "$ts $a $b $http $mem $swap $load $cpu" >>net
tail -n 240 net >net.new
mv net.new net
if [ ! -e sampled ] || [ "$((ts-$(cat sampled)))" -ge 21600 ]; then
 logger -t AXQuality "sample loss-count/avg-ms: $a, $b; HTTPS status/DNS/TTFB: $http; available-kB=$mem swap-used-kB=$swap" && echo "$ts" >sampled
fi
