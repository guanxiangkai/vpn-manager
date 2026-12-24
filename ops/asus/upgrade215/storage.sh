#!/bin/sh
set -eu
umask 077
grep -q '^/dev/sda1 /jffs/.koolshare ext4 rw' /proc/mounts || { rm -f /tmp/upload/ax-storage.json; exit 0; }
mkdir -p /tmp/upload
df -k /koolshare /jffs | awk '
$1=="/dev/sda1" {total=$2;free=$4}
$1=="/dev/mtdblock9" {mem=$2;avail=$4}
END {if(total>0 && mem>0)printf "{\"usb\":%d,\"free\":%d,\"internal\":%d,\"avail\":%d,\"time\":%d}\n",total,free,mem,avail,ts;else exit 1}' ts="$(date +%s)" >/tmp/upload/ax-storage.new
mv /tmp/upload/ax-storage.new /tmp/upload/ax-storage.json
