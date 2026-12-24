#!/bin/sh
# ASUS Merlin event handler. Device-specific firewall data stays on the router.
set -u
umask 077
cd /jffs/axapps || exit 1
exec 9>/tmp/axapps.lock
flock 9 || exit 1
K=/jffs/.koolshare
M=/tmp/mnt/AXAPPS
bound() { grep -qs "^/dev/sda1 $K ext4 rw" /proc/mounts; }
direct() { sh ./direct >/dev/null 2>&1 || :; }
guard() {
    iptables -S INPUT | grep -q ' -j AX_GUARD$' || iptables-restore -n < guard
}
ready() {
    [ "$(dbus get mc3_enable)" = 1 ] && [ "$(dbus get mc3_ipt_closeproxy_sw)" = 1 ] &&
    [ "$(dbus get mc3_set_yamlsel_start)" = AX_AUTO ] && pidof clash >/dev/null &&
    [ "$(netstat -ln | grep -Ec ':(23453|23457|23458) +')" -ge 6 ] &&
    [ "$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' http://192.168.50.1:9990/version)" = 401 ]
}
case "$1" in
    mount)
        [ "$2" = "$M" ] || exit 0
        grep -qs "^/dev/sda1 $M ext4 rw" /proc/mounts || exit 1
        blkid /dev/sda1 | grep -Fq "$(cat uuid)" || exit 1
        bound && exit 0
        mount -o remount,rw,noatime,nodev,nosuid,errors=remount-ro /dev/sda1 "$M" || exit 1
        src="$M/.softcenter/center"
        [ -d "$src" ] && [ ! -L "$src" ] && [ ! -L "$M/.softcenter" ] || exit 1
        mkdir -p /tmp/ax-perp
        grep -q ' /tmp/ax-perp ' /proc/mounts || mount -o bind "$K/perp" /tmp/ax-perp || exit 1
        mount -o bind "$src" "$K" || exit 1
        mount -o bind /tmp/ax-perp "$K/perp" || { umount "$K"; exit 1; }
        exit 0 ;;
    unmount)
        [ "$2" = "$M" ] || exit 0
        direct
        if bound; then umount "$K/perp" && umount -l "$K"; fi
        umount /tmp/ax-perp 2>/dev/null || :
        exit 0 ;;
    direct) direct; exit 0 ;;
    guard) guard; exit $? ;;
    check) ;;
    *) exit 2 ;;
esac
guard || { direct; exit 1; }
if ! bound || ! ready; then
    iptables -t nat -S PREROUTING | grep -q ' -j AX_MAC$' && direct
    iptables -t mangle -S PREROUTING | grep -q ' -j AX_UDP$' && direct
    exit 0
fi
if iptables -t nat -S PREROUTING | grep -q ' -j AX_MAC$' &&
    iptables -t mangle -S PREROUTING | grep -q ' -j AX_UDP$' &&
    ip rule | grep -q 'fwmark 0x2333 lookup 223' &&
    ip route show table 223 | grep -q 'local default dev lo'; then exit 0; fi
direct
grep -q TPROXY /proc/net/ip_tables_targets || modprobe xt_TPROXY || exit 1
ip route replace local 0.0.0.0/0 dev lo table 223 &&
    ip rule add pref 12233 fwmark 0x2333 table 223 &&
    iptables-restore -n < policy || { direct; exit 1; }
