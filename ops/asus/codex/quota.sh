#!/bin/sh
set -eu
umask 077
D=/tmp/ax-codex
mkdir -p "$D"
cd "$D"
exec 8>quota.lock
flock -n 8 || exit 0
M=/koolshare/mc3
for p in AP1 AP2; do
 url=$("$M/bin/yq" ".proxy-providers.$p.url" "$M/yaml_use/AX_AUTO.yaml")
 case "$url" in https://feed.iggv5.com/c/*/platform/clash/iGG-iGuge) ;; *) continue;; esac
 day=30; [ "$p" != AP2 ] || day=25
 printf 'url = "%s"\n' "$url" | curl -qsK - -A clash.meta --max-time 18 -D - -o /dev/null |
 awk -v day="$day" -v t="$(date +%s)" 'tolower($1)=="subscription-userinfo:"{
 gsub(/[;\r]/,"");for(i=2;i<=NF;i++){split($i,x,"=");v[x[1]]=x[2]}
 if(v["total"]+0>0 && "download" in v && "upload" in v)
 printf "{\"used\":%.0f,\"total\":%.0f,\"day\":%d,\"time\":%s}\n",v["download"]+v["upload"],v["total"],day,t
 }' > "$p.tmp"
 [ ! -s "$p.tmp" ] || mv "$p.tmp" "$p.quota"
done
[ -s AP1.quota ] && [ -s AP2.quota ] || exit 1
/usr/bin/jq -s . AP1.quota AP2.quota > /tmp/upload/ax-quota.new
mv /tmp/upload/ax-quota.new /tmp/upload/ax-quota.json
