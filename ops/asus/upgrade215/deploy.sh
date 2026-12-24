#!/bin/sh
set -eu
umask 077
cd /tmp/ax215
A=/jffs/axapps
K=/jffs/.koolshare
U=/tmp/mnt/AXAPPS/.softcenter
[ ! -e "$U/center" ]
[ "$(dbus get mc3_version)" = 2.0.2.A32 ]
[ "$(cat mc3/version)" = 2.1.5 ]
[ ! -e /tmp/mc3 ]
grep -q "^/dev/sda1 $K/mc3 ext4 rw" /proc/mounts
blkid /dev/sda1 | grep -Fq "$(cat "$A/uuid")"
[ -s approved ] && [ -s profile ] && [ -s selected ]
mkdir before
cp "$A/axapps" before/
tar cf before/ks.tar -C "$K" res scripts webs init.d
tar tf before/ks.tar >/dev/null
{ dbus list mc3_; dbus list softcenter_module_mc3_; } >before/dbus
grep '^cru a AX' /jffs/scripts/services-start >jobs
for j in AXSelect AXQuota AXApps; do cru d "$j" || :; done
exec 8>/tmp/ax-codex/run.lock
flock 8
exec 8>&-
trap 'sh /tmp/ax215/restore.sh > /tmp/ax215/undo.log 2>&1' EXIT
echo removing >state
"$A/axapps" direct || :
dbus set mc3_enable=0
sh /koolshare/scripts/mc3_clash_config.sh stop || :
! pidof clash >/dev/null || exit 1
umount "$K/mc3"
umount "$K/extra"
sh /koolshare/scripts/uninstall_mc3.sh || :
[ ! -e "$K/mc3" ] && [ -z "$(dbus get mc3_version)" ] || exit 1
rm -f /tmp/upload/view.txt
echo mounting >state
mkdir "$U/center"
for i in "$K"/* "$K"/.soft* "$K"/.sc_endpoint_default; do
 [ -e "$i" ] || continue
 case "$i" in */perp|*/extra) continue;; esac
 cp -a "$i" "$U/center/"
done
mkdir "$U/center/perp"
cp mount.sh "$A/axapps.new"; chmod 700 "$A/axapps.new"; mv "$A/axapps.new" "$A/axapps"
"$A/axapps" mount /tmp/mnt/AXAPPS
grep -q "^/dev/sda1 $K ext4 rw" /proc/mounts
df -Pk /koolshare | awk 'NR==2 {ok=($4>50000000)} END{exit !ok}'
echo installing >state
mv mc3 /tmp/mc3
( cd /tmp/mc3 && umask 022 && sh install.sh )
[ "$(dbus get mc3_version)" = 2.1.5.A32 ]
echo configuring >state
./configure.sh
./select.sh
"$A/axapps" check
iptables -t nat -S PREROUTING | grep -q AX_MAC
ip addr show tun11 | grep -q 10.77.49.2
sh jobs
trap - EXIT
echo active >state
