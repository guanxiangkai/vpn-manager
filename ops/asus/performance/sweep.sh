#!/bin/sh
# One-off, resumable CODEX sweep. Linux/BusyBox. No changes to running MC3.
set -eu
umask 077
export GOMAXPROCS=1
cd /tmp/ax-codex
out=${1:-sweep.tsv}
case "$out" in sweep.tsv|retry.tsv|confirm.tsv) ;; *) exit 2;; esac
trace_limit=6; file_limit=9
if [ "$out" = retry.tsv ];then trace_limit=10;file_limit=12;fi
touch "$out"
exec 8>sweep.lock
flock -n 8 || exit 1
exec 7>run.lock
d=/tmp/axsweep.$$
mkdir "$d"
pid=""
release(){
 if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :;wait "$pid" 2>/dev/null || :;pid="";fi
 rm -f "$d"/config.yaml "$d"/cache.db "$d"/log "$d"/names "$d"/probe "$d"/batch "$d"/ports "$d"/hash
 flock -u 7
}
trap 'release; rmdir "$d" || :' EXIT
trap 'exit 1' TERM INT HUP
free(){ awk '/MemAvailable:/{print $2}' /proc/meminfo; }
wan(){ awk '/eth4:/{printf "%.0f",$2+$10}' /proc/net/dev; }
quiet(){
 a=$(wan);sleep 1;b=$(wan)
 awk -v a="$a" -v b="$b" 'BEGIN{exit !(b>=a && b-a<1500000)}'
}
slot(){ phase=$(( $(date +%s)%180 )); [ "$phase" -ge 6 ] && [ "$phase" -lt 145 ]; }
M=/koolshare/mc3
Y=$M/bin/yq
start=$(date +%s)
while [ "$(( $(date +%s)-start ))" -lt 2400 ];do
 if ! slot || [ "$(free)" -lt 100000 ] || ! quiet || ! flock -n 7;then sleep 4;continue;fi
 cmp -s names runtime
 if [ ! -s sweep.names ];then cp names sweep.names;cp region-map sweep.map;fi
 cmp -s sweep.names names;cmp -s sweep.map region-map
 [ "$(wc -l <names)" -le 200 ] || exit 2
 [ "$(sort -u names|wc -l)" = "$(wc -l <names)" ] || exit 2
 list=sweep.map
 if [ "$out" != sweep.tsv ];then list="$out.list";fi
 awk 'FILENAME=="sweep.map"{ok[$1]=$2;next}FILENAME==ARGV[2]{done[$1]=1;next} ($1 in ok)&&!($1 in done)&&!seen[$1]++ {print $1,ok[$1]}' sweep.map "$out" - <"$list" |head -20 >"$d/batch"
 if [ ! -s "$d/batch" ];then echo complete;wc -l "$out";exit 0;fi
 echo 'proxies:' >"$d/probe"
 for p in AP1 AP2;do
  f=$("$Y" ".proxy-providers.$p.path" "$M/yaml_use/AX_AUTO.yaml")
  case "$f" in ./yaml_bak/VPN_MC3/*) ;; *) exit 1;; esac
  prefix=A;[ "$p" = AP1 ] || prefix=B
  "$Y" ".proxies | .[].name |= \"$prefix \" + . + \" [$p]\" | .[].udp = true" "$M/$f" >>"$d/probe"
 done
 "$Y" '.proxies[].name' "$d/probe" >"$d/names"; cmp -s names "$d/names"
 md5sum "$d/probe"|cut -d' ' -f1 >"$d/hash"
 if [ ! -s sweep.hash ];then cp "$d/hash" sweep.hash;fi
 cmp -s sweep.hash "$d/hash";rm "$d/hash"
 awk 'NR==FNR{ok[$1]=1;next} /^- /{i++} !i||ok[36999+i]' "$d/batch" "$d/probe" >"$d/config.yaml"
 awk '{print $1+1500}' "$d/batch" >"$d/ports"
 printf '\nlisteners: ' >>"$d/config.yaml"
 /usr/bin/jq -Rn --rawfile names names '[inputs|tonumber|. as $n|{name:("bench"+tostring),type:"http",listen:"127.0.0.1",port:$n,proxy:($names|split("\n"))[$n-38500]}]' <"$d/ports" | /usr/bin/jq -c . >>"$d/config.yaml"
 printf 'rules: ["MATCH,REJECT"]\nlog-level: error\nipv6: false\n' >>"$d/config.yaml"
 [ "$(netstat -lnt|grep -c '127.0.0.1:38[56][0-9][0-9] ')" -eq 0 ] || exit 4
 "$M/bin/clash" -d "$d" -f "$d/config.yaml" </dev/null >"$d/log" 2>&1 &
 pid=$!
 i=0
 while [ "$(netstat -lnt|grep -c '127.0.0.1:38[56][0-9][0-9] ')" -lt "$(wc -l <"$d/ports")" ];do
  kill -0 "$pid"; i=$((i+1));[ "$i" -lt 13 ]||exit 4;sleep 1
 done
 while read -r n cc; do
  slot && [ "$(free)" -ge 34000 ] && quiet && slot || break
  kill -0 "$pid"
  proxy=http://127.0.0.1:$((n+1500))
  state=unknown;ms=0;rate=0;bulk=0
  loc=$(curl -qfs -x "$proxy" --max-time "$trace_limit" https://chatgpt.com/cdn-cgi/trace |sed -n 's/^loc=\([A-Z][A-Z]\)$/\1/p')
  case "$loc" in [A-Z][A-Z]) state=mismatch;; *) loc=--;; esac
  if [ "$loc" = "$cc" ];then
   state=codex
   if r=$(curl -qs -x "$proxy" --max-time 7 -o /dev/null -w '%{http_code} %{content_type} %{time_starttransfer}' https://chatgpt.com/backend-api/codex/models);then
    case "$r" in '401 application/json'*)
     ms=$(awk -v v="${r##* }" 'BEGIN{print int(1000*v)}')
     state=download
     if data=$(curl -qs -x "$proxy" --max-time "$file_limit" --max-filesize 1048576 --limit-rate 6M -o /dev/null -w '%{http_code} %{size_download} %{time_starttransfer} %{time_total}' 'https://speed.cloudflare.com/__down?bytes=1048576');then
      if values=$(echo "$data"|awk '$1==200&&$2==1048576&&$4>$3{printf "%.3f %.3f",$2*8/1e6/$4,$2*8/1e6/($4-$3);ok=1}END{exit !ok}');then
       rate=${values% *};bulk=${values#* };state=ok
      fi
     fi;;
    esac
   fi
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$n" "$cc" "${loc:---}" "$state" "$ms" "$rate" "$bulk" "$(date +%s)" >>"$out"
 done <"$d/batch"
 release
 wc -l "$out"
done
exit 5
