#!/bin/sh
set -eu
cd /tmp/ax215
umask 077
api(){
 printf 'header = "Authorization: Bearer %s"\n' "$(dbus get mc3_set_dashboard_password)" | curl -qfsK - --max-time 6 "http://192.168.50.1:9990/$1" $2
}
i=0
until api proxies/CODEX '' >state.json; do i=$((i+1)); [ "$i" -lt 10 ] || exit 1; sleep 1; done
name=$(cat selected)
/usr/bin/jq -e --arg n "$name" '.all|index($n)!=null' state.json >/dev/null || name=$(/usr/bin/jq -r '[.all[]|select(.!="REJECT")][0]' state.json)
[ -n "$name" ] && [ "$name" != null ] || exit 1
/usr/bin/jq -cn --arg name "$name" '{name:$name}' > choice
api proxies/CODEX '-X PUT -H Content-Type:application/json --data-binary @choice'
api proxies/CODEX '' | /usr/bin/jq -e --arg n "$name" '.now==$n' >/dev/null
echo "$name" >/tmp/ax-codex/selected
