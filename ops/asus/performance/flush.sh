#!/bin/sh
set -eu
umask 077
m=/tmp/mnt/AXAPPS
cd /tmp/ax-codex
exec 6>flush.lock
flock -n 6 || exit 0
grep -q "^/dev/sda1 $m ext4 rw" /proc/mounts || exit 1
blkid /dev/sda1 | grep -Fq 'UUID="2874aecd-48c4-4194-a39a-19c452d1d36e"' || exit 1
cd "$m"
[ ! -L .quality ] || exit 1
mkdir -p .quality
cd .quality
[ "$(df -k . | awk 'END{print $4}')" -gt 131072 ] || exit 1
day=$(date +%Y%m%d)
[ "$day" -ge 20260101 ] || exit 1
D=/tmp/ax-codex
if [ ! -s "$D/history" ]; then
 ( flock -n 7 || exit 0
   [ ! -s "$D/history" ] || exit 0
   for f in $(ls nodes.???????? 2>/dev/null | sort | tail -2); do cat "$f"; done | tail -2880 >"$D/history"
 ) 7>"$D/run.lock"
fi
save(){
 src=$1
 if [ ! -f "$D/$src.pending" ]; then
  ( flock -n 7 || exit 0
    [ ! -s "$D/$src" ] || mv "$D/$src" "$D/$src.pending"
  ) 7>"$D/$2.lock"
 fi
 if [ -s "$D/$src.pending" ]; then
  cat "$D/$src.pending" >>"$3.$day"
  logger -t AXQuality "USB $3 rows=$(wc -l <"$D/$src.pending") archived" || :
  rm -f "$D/$src.pending"
 fi
 ls "$3".???????? 2>/dev/null | sort -r | sed '1,30d' | while read -r old; do
  case "$old" in "$3".[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) rm -f "$old";; esac
 done
}
save queue run nodes
save net monitor network
# Small fixed snapshot. Only touch verified AXAPPS, independent of the VPN.
(
 flock -n 7 || exit 0
 if [ -s "$D/speed" ]; then
  if ! cmp -s "$D/speed" speed.tsv; then
   cp "$D/speed" speed.new && mv speed.new speed.tsv
  fi
 elif [ -s speed.tsv ] && [ ! -L speed.tsv ]; then
  tail -600 speed.tsv >"$D/speed.new" && mv "$D/speed.new" "$D/speed"
 fi
) 7>"$D/run.lock"
