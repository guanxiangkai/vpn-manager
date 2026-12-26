#!/bin/sh
# All callers hold run.lock. Always operate in the selector working directory.
# Failed transfers count against the data budget, never as a zero Mbps sample.
set -eu
umask 077
sig=$(cat generation)
[ "${#sig}" = 32 ] || exit 1
case "$sig" in *[!a-f0-9]*) exit 1;; esac
now=$(date +%s)
touch speed
case "${1:-}" in
 import)
  cmp -s names sweep.names && cmp -s region-map sweep.map && cmp -s generation sweep.hash || exit 2
  shift
  [ "$#" -gt 0 ] || exit 2
  awk -v sig="$sig" -v now="$now" '
   FILENAME=="names"{name[FNR+36999]="@" $0;next}
   FILENAME=="region-map"{cc[$1]=$2;next}
   NF==8 && $1 in cc && $2==cc[$1] && $3==$2 && $4=="ok" && $5>0 &&
    $6~/^[0-9]+[.][0-9]+$/ && $7~/^[0-9]+[.][0-9]+$/ && $7>0 && $6>0 &&
    $8>now-172800 && $8<=now {print $8 "\t" $6 "\t" $7 "\t" name[$1] "\t" sig}
  ' names region-map FS='\t' "$@" >speed.add
  [ -s speed.add ] || exit 2
  cat speed speed.add | awk '!seen[$0]++' | tail -600 >speed.new
  mv speed.new speed
  rm -f speed.add
  ;;
 refresh)
  # One 1 MiB download at most, on a passing local listener. Reuse the
  # already running isolated worker. Avoid delaying the active node choice.
  [ -s ranked ] || exit 0
  testport=$(awk -v sig="$sig" -v now="$now" '
   FILENAME=="names"{name[FNR+36999]="@" $0;next}
   FILENAME=="region-map"{cc[$1]=$2;next}
   FILENAME=="ranked" && ($1 in cc) && cc[$1]==$2 {ok[$1]=1;next}
   FILENAME=="speed" && NF==5 && $1<=now && $1>now-86400 {
     attempts++
     if ($5==sig && ($3>0 || $1>now-3600)) recent[$4]=1
   }
   END{if(attempts>=100) exit
    for (n in ok) if (!(name[n] in recent)) {print n;exit}
   }' names region-map ranked FS='\t' speed)
  [ -n "$testport" ] || exit 0
  [ "$(awk '/MemAvailable:/{print $2}' /proc/meminfo)" -gt 39000 ] || exit 0
  wan(){ awk '/eth4:/{printf "%.0f",$2+$10}' /proc/net/dev; }
  a=$(wan);sleep 1;b=$(wan)
  awk -v a="$a" -v b="$b" 'BEGIN{exit !(a>0 && b>=a && b-a<1500000)}' || exit 0
  row=$(curl -qs -x "http://127.0.0.1:$testport" --max-time 9 --max-filesize 1048576 --limit-rate 6M -o /dev/null -w '%{http_code} %{size_download} %{time_starttransfer} %{time_total}' 'https://speed.cloudflare.com/__down?bytes=1048576') || row=''
  awk -v n="$testport" -v sig="$sig" -v ts="$now" -v row="$row" '
   NR+36999==n {
    if(split(row,f," ")==4 && f[1]==200 && f[2]==1048576 && f[4]>f[3] && f[3]>0) {
     total=8.388608/f[4];bulk=8.388608/(f[4]-f[3])
    }
    printf "%s\t%.3f\t%.3f\t@%s\t%s\n",ts,total,bulk,$0,sig
   }' names >>speed
  tail -600 speed >speed.new && mv speed.new speed
  ;;
 *) exit 2;;
esac
