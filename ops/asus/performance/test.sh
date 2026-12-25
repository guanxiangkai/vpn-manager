#!/bin/sh
set -eu
p=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
cd "$t"
for f in "$p"/*.sh "$p"/../codex/cycle.sh; do busybox sh -n "$f"; done
for app in awk sort cut; do ln -s "$(which busybox)" "$app"; done
export PATH="$t:$PATH"
printf '#!/bin/sh\necho "$*" >>logger.out\n' >logger; chmod +x logger
printf 'Node X\nNode Y\nNode Z\n' > names
printf '37000\n37001\n37002\n' > picks
printf '37000 JP 0.220\n37001 SG 0.300\n' > ranked
busybox sh "$p/score.sh"
cmp quality ranked
[ "$(wc -l <queue)" = 3 ]
for i in 1 2 3; do printf '%s\t0\t@Node X\n' "$(date +%s)" >>history; done
busybox sh "$p/score.sh"
[ "$(head -1 quality)" = '37001 SG 0.300' ]
printf 'Node Y\nNode X\nNode Z\n' > names
busybox sh "$p/score.sh"
[ "$(head -1 quality)" = '37000 JP 0.220' ]
: >ranked
busybox sh "$p/score.sh"
[ ! -s quality ]
echo 'PASS cold start, history, reorder, all failed'
mkdir usb
sed -e "s|/tmp/mnt/AXAPPS|$t/usb|g;s|/tmp/ax-codex|$t|g;s|/proc/mounts|$t/mounts|g" "$p/flush.sh" > flush
: >mounts
if busybox sh flush; then exit 1; fi
[ -s queue ]
echo "/dev/sda1 $t/usb ext4 rw,nodev 0 0" >mounts
echo '#!/bin/sh' >blkid
chmod +x blkid
if busybox sh flush; then exit 1; fi
echo "echo 'UUID=\"2874aecd-48c4-4194-a39a-19c452d1d36e\"'" >>blkid
echo test >net
busybox sh flush
[ ! -e queue ] && [ ! -e net ] || exit 1
[ "$(cat usb/.quality/nodes.* | wc -l)" = 12 ]
rm history
busybox sh flush
[ "$(wc -l <history)" = 12 ]
echo 'PASS missing disk, UUID mismatch, batch flush, restore'
printf '#!/bin/sh\necho "64 bytes time=10.0 ms"\necho "64 bytes time=20 ms"\n' >ping
printf '#!/bin/sh\necho "200 0.005 0.230"\n' >curl
chmod +x ping curl
sed "s|/tmp/ax-codex|$t|g;s|^ ping | ./ping |" "$p/monitor.sh" >sample
busybox sh sample
awk 'NF!=18 || $2!=1 || $3!=15 || $6!=200 {exit 1}' net
echo 'PASS simulated loss, RTT, HTTP and live dev host counters'
mkdir -p box/scripts box/live
cp "$p"/score.* "$p"/monitor.sh "$p"/../codex/cycle.sh box/scripts/
cp flush box/scripts/flush.sh
sed "s|/tmp/axquality/scripts|$t/box/scripts|;s|/jffs/axapps/codex|$t/box/live|;s|/tmp/ax-codex|$t|" "$p/install.sh" >install
printf '#!/bin/sh\ncase "$1" in l) cat "$mock";; a) [ "$2" != "${fail:-}" ] || exit 1; echo "$2" >>"$mock";; d) sed -i "/$2/d" "$mock";; esac\n' >cru
chmod +x cru
export mock="$t/jobs"
touch jobs
(cd "$p" && git show 4e9f6a8:ops/asus/codex/cycle.sh) >original
cp original box/live/cycle.sh
if fail=AXFlush busybox sh install; then exit 1; fi
cmp original box/live/cycle.sh
[ ! -s jobs ]
busybox sh install
cmp box/live/cycle.sh box/scripts/cycle.sh
[ "$(wc -l <jobs)" = 2 ]
echo 'PASS injected scheduler failure, rollback and install'
