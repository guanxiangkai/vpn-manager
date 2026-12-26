#!/bin/sh
set -eu
umask 077
# Lower only this job and its children. Leave the production core and VPN alone.
if [ "${AX_PROBE_NICED:-0}" != 1 ] && [ -x /bin/nice ]; then
 export AX_PROBE_NICED=1
 exec /bin/nice -n 12 sh "$0" "$@"
fi
# On this Broadcom platform the firmware gives user processes CPUs 0-1.
# Keep the probe off CPU 1, which handles most network soft interrupts.
if grep -q '^Cpus_allowed_list:[[:space:]]*0-1$' /proc/self/status; then
 taskset -p 1 "$$" >/dev/null 2>&1 || :
fi
export GOMAXPROCS=1
B=$(cd "$(dirname "$0")" && pwd)
D=/tmp/ax-codex
mkdir -p "$D"
cd "$D"
exec 7>run.lock
flock -n 7 || exit 0
# Stay clear of the minute-boundary firmware watchdogs.
case "$(date +%S)" in 0?) sleep 12;; esac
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
# Changing provider content invalidates speed, including reused node names.
md5sum probe.yaml | cut -d' ' -f1 >generation
# Read the actual selector before applying stickiness; local state may lag
# after a manual switch, an API timeout, or an interrupted cycle.
cur=$(api proxies/CODEX '' | "$J" -er '.now | select(type=="string" and length>0)') || exit 2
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
# The standalone installer may not include performance scoring.
if [ -s history ] && [ -s "$B/score.awk" ] && grep -q 'mode=="plan"' "$B/score.awk"; then
 # Only anonymous integer IDs leave the parser. Never log server details.
 # Reject incomplete tuples and fall back to independent candidates.
 "$Y" '.proxies[] | [.server, .port, .type] | .[]' probe.yaml |
  awk -v count="$(wc -l <names)" '
    NR%3==1 {server=tolower($0)}
    NR%3==2 {port=$0}
    NR%3==0 {
      if (!server || server=="null" || port !~ /^[0-9]+$/ || !$0 || $0=="null") bad=1
      k=server SUBSEP port SUBSEP $0
      if (!(k in ids)) ids[k]=++total
      print 36999+NR/3,ids[k]
    }
    END {if (bad || NR!=3*count) exit 1}' >endpoint-ids || : >endpoint-ids
 awk -v mode=plan -v ts="$(date +%s)" -v current="$((36999+${now:-0}))" -f "$B/score.awk" names region-map FS='\t' history >plan.new
 if [ -s plan.new ]; then
  awk 'FILENAME=="region-map"{ok[$1]=1;next} NF!=1 || !($1 in ok) || seen[$1]++ || FNR>6 {exit 1}' region-map plan.new
  mv plan.new picks
 fi
fi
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
# Observe only byte deltas of the selected CODEX route during normal probes.
# Do not store connection IDs, destinations or payloads or generate speed traffic.
sample_bytes(){
 api connections '' | "$J" -r --arg n "$cur" '.connections[]|select(.chains[0]==$n and (.chains|index("CODEX")))|[.id,.download]|@tsv'
}
measure(){
 before=$(sample_bytes) || return 0
 [ -n "$before" ] || return 0
 begin=$(cut -d' ' -f1 /proc/uptime)
 sleep 2
 after=$(sample_bytes) || return 0
 end=$(cut -d' ' -f1 /proc/uptime)
 rate=$(printf '%s\n--\n%s\n' "$before" "$after" | awk -v dt="$(awk -v a="$begin" -v b="$end" 'BEGIN{print b-a}')" '
  /^--$/{second=1;next}
  NF==2 && !second {bytes[$1]=$2;next}
  NF==2 && ($1 in bytes) && $2>bytes[$1] {d+=$2-bytes[$1]}
  END{if(dt>=1 && dt<=6 && d>0)printf "%.4f",d*8/1000000/dt}')
 [ -n "$rate" ] || return 0
 printf '%s\t%s\t@%s\n' "$(date +%s)" "$rate" "$cur" >>traffic
 tail -480 traffic >traffic.new && mv traffic.new traffic
}
# Bounded pairs keep TLS handshakes from crowding out active traffic.
wait_pair(){
 for j in $jobs; do wait "$j" || :; done
 jobs=""
}
jobs=""
meter=""
if [ "${1:-}" != trial ] && [ "$cur" != REJECT ]; then measure & meter=$!; fi
for n in $(cat picks); do
 "$B/one.sh" "$n" &
 child=$!
 if [ -z "$jobs" ]; then
  jobs=$child
 else
  jobs="$jobs $child"
  wait_pair
 fi
done
wait_pair
if [ -n "$meter" ]; then wait "$meter" || :; fi
# One retry for a transient incumbent failure, only on a reviewed listener.
if [ -n "$now" ]; then
 incumbent=$((36999+now))
 if [ ! -s "result.$incumbent" ] && grep -qx "$incumbent" picks; then
  "$B/one.sh" "$incumbent" || :
 fi
fi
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
  api proxies/CODEX '-X PUT -H Content-Type:application/json --data-binary @choice' || :
 fi
 # Retry readback only. A timed-out write must never be replayed blindly.
 verified=0
 for attempt in 1 2 3; do
  if api proxies/CODEX '' | "$J" -e --arg n "$name" '.now==$n' >/dev/null; then verified=1; break; fi
  sleep 1
 done
 [ "$verified" = 1 ] || exit 6
 printf '%s\n' "$name" >selected.new && mv selected.new selected
 if [ "$use_quality" = 1 ] && [ ! -f quality-verified ]; then
  logger -t AXQuality "CODEX selected and verified, passing=$(wc -l <quality), history=$(wc -l <history), ttfb=$t" && touch quality-verified || :
 fi
 "$J" -nc --arg cc "$cc" --arg node "$name" --argjson t "$t" --argjson time "$(date +%s)" '{cc:$cc,node:$node,ms:($t*1000|round),time:$time}' >/tmp/upload/ax-health.new
 mv /tmp/upload/ax-health.new /tmp/upload/ax-health.json
fi

if [ "${1:-}" != trial ] && [ "$use_quality" = 1 ] && [ -x "$B/speed.sh" ] && kill -0 "$pid" 2>/dev/null; then
 "$B/speed.sh" refresh || :
fi
