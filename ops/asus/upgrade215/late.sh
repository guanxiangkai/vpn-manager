#!/bin/sh
# Only if the USB mount completed after the WAN startup event.
set -eu
[ "${1:-}" = /tmp/mnt/AXAPPS ] || exit 0
sleep 75
grep -q '^/dev/sda1 /jffs/.koolshare ext4 rw' /proc/mounts || exit 0
blkid /dev/sda1 | grep -Fq "$(cat /jffs/axapps/uuid)" || exit 1
[ "$(dbus get mc3_enable)" = 1 ] || exit 0
[ "$(dbus get mc3_set_yamlsel_start)" = AX_AUTO ] || exit 0
[ "$(dbus get mc3_ipt_closeproxy_sw)" = 1 ] || exit 0
/jffs/axapps/storage.sh
if ! pidof clash >/dev/null; then
 /jffs/axapps/axapps guard
 sh /koolshare/scripts/mc3_clash_config.sh start
 /jffs/axapps/codex/cycle.sh
 /jffs/axapps/axapps check
fi
[ -s /tmp/upload/ax-quota.json ] || /jffs/axapps/codex/quota.sh
