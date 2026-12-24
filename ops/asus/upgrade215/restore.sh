#!/bin/sh
umask 077
cd /tmp/ax215 || exit 1
[ ! -e healthy ] || exit 0
mkdir undoing || exit 0
echo rollback >state
A=/jffs/axapps
K=/jffs/.koolshare
"$A/axapps" direct
if grep -q " $K ext4 " /proc/mounts; then
 killall clash 2>/dev/null
 sleep 1
 umount "$K/perp" || :
 umount -l "$K" || exit 1
fi
cp before/axapps "$A/axapps"
tar xf before/ks.tar -C "$K" || exit 1
for part in mc3 extra; do
 mkdir -p "$K/$part"
 grep -q " $K/$part ext4 " /proc/mounts || mount -o bind "/tmp/mnt/AXAPPS/.softcenter/$part" "$K/$part" || exit 1
done
for k in $(dbus list mc3_ |cut -d= -f1);do dbus remove "$k"; done
while IFS= read -r line; do dbus set "$line"; done <before/dbus
cd /tmp/ax215
sh /koolshare/scripts/mc3_clash_config.sh restart
./select.sh
"$A/axapps" check
sh jobs
echo restored >state
