#!/bin/sh
set -eu
b=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
cd "$t"
ln -s "$(which busybox)" awk; export PATH="$t:$PATH"
cat >old <<'EOT'
jffs_space(){
 local JFFS_AVAL=$(df | grep -w "/jffs" | awk '{print $4}')
 echo ${JFFS_AVAL}
}
df(){ cat rows; }
n=$(jffs_space)
echo $((n - 2048))
EOT
echo '/dev/mtd 48000 2400 45600 5% /jffs' >root
echo '/dev/sda1 61000000 75000 60925000 1% /jffs/.koolshare' >usb
cat root usb >rows
if busybox sh old 2>/dev/null; then exit 1; fi
busybox sh "$b/prepare-jffs.sh" old >candidate
busybox sh -n candidate
for files in root 'root usb' 'usb root'; do
 cat $files >rows
 [ "$(busybox sh candidate)" = 43552 ]
done
for files in usb 'root root'; do
 cat $files >rows
 [ "$(busybox sh candidate)" = -2048 ]
done
if busybox sh "$b/prepare-jffs.sh" candidate >/dev/null; then exit 1; fi
echo "PASS baseline failure, internal only, both orders, missing and ambiguous mount, unknown version rejected"
