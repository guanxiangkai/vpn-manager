#!/bin/sh
# Run locally on the home LAN only, after checking kernel and disk logs.
set -eu
umask 077
m=/tmp/mnt/AXAPPS
grep -q "^/dev/sda1 $m ext4 rw" /proc/mounts || exit 1
blkid /dev/sda1 | grep -Fq 'UUID="2874aecd-48c4-4194-a39a-19c452d1d36e"' || exit 1
cd "$m"
[ ! -L .quality ] || exit 1
mkdir -p .quality
cd .quality
file=$PWD/trial.swap
exec 8>/tmp/ax-swap.lock
flock -n 8 || exit 1
case "${1:-}" in
 start)
  [ ! -e "$file" ] && [ ! -L "$file" ] || exit 1
  [ "$(wc -l </proc/swaps)" -eq 1 ] || exit 1
  [ "$(df -k . | awk 'END{print $4}')" -gt 1048576 ] || exit 1
  cat /proc/sys/vm/swappiness > /tmp/ax-original-swappiness
  trap 'rm -f "$file"' EXIT
  nice -n 15 dd if=/dev/zero of="$file" bs=1024 count=524288
  chmod 600 "$file"
  mkswap "$file"
  trap - EXIT
  swapon "$file" || { rm -f "$file"; exit 1; }
  echo 10 >/proc/sys/vm/swappiness
  ;;
 stop)
  used=$(awk -v f="$file" '$1==f{print $4}' /proc/swaps)
  [ -n "$used" ] || exit 1
  [ "$(awk '/MemAvailable/{print $2}' /proc/meminfo)" -gt "$((used+98304))" ] || exit 1
  swapoff "$file"
  cat /tmp/ax-original-swappiness >/proc/sys/vm/swappiness
  rm -f "$file"
  ;;
 *) exit 2;;
esac
cat /proc/swaps
