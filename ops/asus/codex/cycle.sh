#!/bin/sh
set -eu
umask 077
B=$(cd "$(dirname "$0")" && pwd)
D=/tmp/ax-codex
mkdir -p "$D"
cd "$D"
exec 7>run.lock
flock -n 7 || exit 0
[ "$(dbus get mc3_enable)" = 1 ] && [ "$(dbus get mc3_set_yamlsel_start)" = AX_AUTO ] || exit 0
[ "$(awk '/MemAvailable/{print $2}' /proc/meminfo)" -gt 82000 ] || exit 1
api(){
 printf 'header = "Authorization: Bearer %s"\n' "$(dbus get mc3_set_dashboard_password)" | curl -qfsK - --max-time 5 "http://192.168.50.1:9990/$1" $2
}
M=/koolshare/mc3
Y=$M/bin/yq
J=/usr/bin/jq
echo 'proxies:' > probe.yaml
for p in AP1 AP2; do
 f=$("$Y" ".proxy-providers.$p.path" "$M/yaml_use/AX_AUTO.yaml")
 case "$f" in ./yaml_bak/VPN_MC3/*) ;; *) exit 1;; esac
 prefix=A; [ "$p" = AP1 ] || prefix=B
 "$Y" ".proxies | .[].name |= \"$prefix \" + . + \" [$p]\" | .[].udp = true" "$M/$f" >>probe.yaml
done
"$Y" '.proxies[].name' probe.yaml > names
[ "$(wc -l <names)" -le 250 ] || exit 1

api providers/proxies '' | "$J" -r '[.providers.AP1.proxies[],.providers.AP2.proxies[]]|.[].name' > runtime
cmp -s runtime names || exit 2
cur=$(cat selected 2>/dev/null || echo REJECT)
now=$(grep -Fnx "$cur" names | cut -d: -f1)
# CODEX policy: only reviewed labels from these providers. Unknowns stay idle.
# https://help.openai.com/en/articles/7947663
awk -v allow=" DE FR IN JP KR MY PH SG TR TW GB US VN " '
 (($1=="A" && $NF=="[AP1]") || ($1=="B" && $NF=="[AP2]")) && $3=="-" {
  iso=($2=="UK" ? "GB" : $2)
  if (iso ~ /^[A-Z][A-Z]$/ && index(allow," " iso " ")) print NR+36999,iso
 }' names >region-map
{ [ -z "$now" ] || echo "$((36999+now))"; head -n 3 leaders 2>/dev/null || :; cut -d' ' -f1 region-map | shuf; } |
 awk 'FILENAME=="region-map"{ok[$1]=1;next} ($1 in ok) && !seen[$1]++ && count++<6 {print $1}' region-map - >picks
if [ ! -s picks ]; then
 rm -f probe.yaml small.yaml
 logger -t AXQuality "No reviewed CODEX candidates; skipped all probes"
 exit 4
fi
awk 'NR==FNR {a[$1]=1;next} /^- / {i++} i==0 || a[36999+i]' picks probe.yaml > small.yaml
printf 'listeners: ' >>small.yaml
"$J" -Rn --rawfile names names '[inputs|tonumber|. as $n|{name:("p"+tostring),type:"http",listen:"127.0.0.1",port:$n,proxy:($names|split("\n"))[$n-37000]}]' <picks | "$J" -c . >>small.yaml
printf 'rules: ["MATCH,REJECT"]\nlog-level: error\nipv6: false\n' >>small.yaml
rm -f result.37*
"$M/bin/clash" -d "$D" -f "$D/small.yaml" </dev/null >check.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || :; rm -f small.yaml probe.yaml' EXIT
i=0
while [ "$(netstat -lnt | grep -c '127.0.0.1:37[0-2][0-9][0-9] ')" -lt "$(wc -l < picks)" ]; do
 kill -0 "$pid"
 i=$((i+1)); [ "$i" -lt 21 ] || exit 3
 sleep 1
done
kill -0 "$pid"
jobs=""
for n in $(cat picks); do "$B/one.sh" "$n" & jobs="$jobs $!"; done
for j in $jobs; do wait "$j" || :; done
cat result.37* 2>/dev/null | sort -k3n > ranked
use_quality=0
if [ "${1:-}" != trial ] && [ -x "$B/score.sh" ] && "$B/score.sh"; then
 use_quality=1
fi
if [ ! -s ranked ]; then
 echo "0 -- 0" > best
 if [ ! -e missed ]; then touch missed; exit 1; fi
else
 rm -f missed
 if [ "$use_quality" = 1 ]; then
  cut -d' ' -f1 quality > leaders
  sort -n scores | awk -v n="$now" 'NR==1{row=$2" "$3" "$4;score=$1} n && $2==36999+n && $1<=score+350 {row=$2" "$3" "$4} END{print row}' > best
 else
 cut -d' ' -f1 ranked > leaders
 awk -v n="$now" 'NR==1{row=$0;score=$3} n && $1==36999+n && $3<=score+0.35 {row=$0} END{print row}' ranked > best
 fi
fi
read -r n cc t < best
name=REJECT
if [ "$n" -gt 0 ]; then name=$(sed -n "$((n-36999))p" names); fi
if [ "$n" -gt 0 ]; then
 "$B/approved.sh"
 if [ "${1:-}" != trial ]; then
  api providers/proxies/Checked '-X PUT'
  api proxies/CODEX '' | "$J" -r '.all[]|select(.!="REJECT")' | sort > live
  cmp -s eligible live || exit 5
 fi
fi
if [ "${1:-}" != trial ]; then
 api proxies/CODEX '' > state
 if [ "$("$J" -r .now state)" != "$name" ]; then
  "$J" -cn --arg name "$name" '{name:$name}' > choice
  api proxies/CODEX '-X PUT -H Content-Type:application/json --data-binary @choice'
 fi
 api proxies/CODEX '' | "$J" -e --arg n "$name" '.now==$n' >/dev/null
 echo "$name" >selected
 if [ "$use_quality" = 1 ] && [ ! -f quality-verified ]; then
  logger -t AXQuality "CODEX selected and verified, passing=$(wc -l <quality), history=$(wc -l <history), ttfb=$t" && touch quality-verified || :
 fi
 "$J" -nc --arg cc "$cc" --arg node "$name" --argjson t "$t" --argjson time "$(date +%s)" '{cc:$cc,node:$node,ms:($t*1000|round),time:$time}' >/tmp/upload/ax-health.new
 mv /tmp/upload/ax-health.new /tmp/upload/ax-health.json
fi
