#!/bin/sh
set -eu
umask 077
cd /tmp/ax-codex
M=/koolshare/mc3
J=/usr/bin/jq
api(){
 printf 'header = "Authorization: Bearer %s"\n' "$(dbus get mc3_set_dashboard_password)" | curl -qfsK - --max-time 15 "http://192.168.50.1:9990/$1" $2
}
ver=$1
case "$ver" in next|prev) ;; *) exit 1;; esac
if [ "$ver" = next ]; then
 read -r n cc t < best
 [ "$n" -gt 0 ]
 name=$(sed -n "$((n-36999))p" names)
 "$J" -cn --arg name "$name" '{name:$name}' >choice
else
 cru d AXSelect || :
 cru d AXQuota || :
fi
for dir in yaml_use yaml_bak; do
 cp "$dir.$ver" "$M/$dir/.axnew"
 mv "$M/$dir/.axnew" "$M/$dir/AX_AUTO.yaml"
done
echo '{"path":"/koolshare/mc3/yaml_use/AX_AUTO.yaml"}' >payload
api configs '-X PUT -H Content-Type:application/json --data-binary @payload'
if [ "$ver" = next ]; then
 api proxies/CODEX '-X PUT -H Content-Type:application/json --data-binary @choice'
 api proxies/CODEX '' >state
 "$J" -e --arg n "$name" '.now==$n' state >/dev/null
 echo "$name" >selected
 "$J" -nc --arg cc "$cc" --arg node "$name" --argjson t "$t" --argjson time "$(date +%s)" '{cc:$cc,node:$node,ms:($t*1000|round),time:$time}' >/tmp/upload/ax-health.json
fi
for file in "$M/dashboard/mc3/index.html" /koolshare/webs/Module_mc3_dashboard.asp; do
 cp "${file##*/}.$ver" "$file.axnew"
 chmod 644 "$file.axnew"
 mv "$file.axnew" "$file"
done
echo "$ver applied"
