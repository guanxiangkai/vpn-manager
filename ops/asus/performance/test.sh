#!/bin/sh
set -eu
p=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
cd "$t"
for f in "$p"/*.sh "$p"/../codex/one.sh "$p"/../codex/cycle.sh; do busybox sh -n "$f"; done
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
cp "$p"/score.* "$p"/monitor.sh "$p"/../codex/one.sh "$p"/../codex/cycle.sh box/scripts/
cp flush box/scripts/flush.sh
sed "s|/tmp/axquality/scripts|$t/box/scripts|;s|/jffs/axapps/codex|$t/box/live|;s|/tmp/ax-codex|$t|" "$p/install.sh" >install
printf '#!/bin/sh\ncase "$1" in l) cat "$mock";; a) [ "$2" != "${fail:-}" ] || exit 1; echo "$2" >>"$mock";; d) sed -i "/$2/d" "$mock";; esac\n' >cru
chmod +x cru
export mock="$t/jobs"
touch jobs
(cd "$p" && git show 4e9f6a8:ops/asus/codex/cycle.sh) >original
cp original box/live/cycle.sh
echo before >box/live/one.sh
if fail=AXFlush busybox sh install; then exit 1; fi
cmp original box/live/cycle.sh
grep -qx before box/live/one.sh
[ ! -s jobs ]
busybox sh install
cmp box/live/one.sh box/scripts/one.sh
cmp box/live/cycle.sh box/scripts/cycle.sh
[ "$(wc -l <jobs)" = 2 ]
echo 'PASS injected scheduler failure, rollback and install'
sed -n '/^# CODEX policy/,/region-map - >picks/p' "$p/../codex/cycle.sh" >pick
printf 'A HK - x [AP1]\nB ChatGPT & AI [AP2]\nA UK - test [AP1]\nB US - test [AP2]\nA JP - bad [AP2]\n' >names
printf '37001\n37004\n37003\n' >leaders
now=1 busybox sh pick
printf '37003\n37002\n' | cmp - picks
sed "s|/tmp/ax-codex|$t|" "$p/../codex/one.sh" >worker
printf '#!/bin/sh\necho call >>calls\ncase "$*" in *trace*) echo "loc=$loc";; *) echo "401 application/json 0.1";; esac\n' >curl
chmod +x curl
if loc=HK busybox sh worker 37000; then exit 1; fi
[ ! -e calls ]
if loc=US busybox sh worker 37002; then exit 1; fi
[ "$(wc -l <calls)" = 1 ]
loc=GB busybox sh worker 37002
grep -qx '37002 GB 0.1' result.37002
head -2 names >short
mv short names
now=1 busybox sh pick
[ ! -s picks ]
echo 'PASS excluded current, stale leaders, unknown, mismatched exit, UK/GB and empty set'
printf 'ignored HK\nincumbent\nsame\nother\nfast\nfailed\nfailed3\nold\nnew\n' >names
printf '37001 SG\n37002 SG\n37003 JP\n37004 US\n37005 JP\n37006 DE\n37007 KR\n37008 PH\n' >region-map
: >history
for sample_ts in 15000 15180 15360; do
 for pair in 'same 315' 'other 380' 'fast 340' 'failed3 0' 'old 800'; do
  set -- $pair
  printf '%s\t%s\t@%s\n' "$sample_ts" "$2" "$1" >>history
 done
done
printf '15200\t0\t@failed\n15300\t0\t@failed\n' >>history
plan(){
 busybox awk -v ts="$1" -v current="$2" -v mode=plan -f "$p/score.awk" names region-map FS='\t' history >planned
}
plan 15400 37001
[ "$(head -1 planned)" = 37001 ]
[ "$(sed -n '2p' planned)" = 37004 ]
[ "$(sort -u planned|wc -l)" = 6 ]
! grep -Eq '^3700[056]$' planned || exit 1
grep -qx 37008 planned
printf '37005 JP\n37006 DE\n' >region-map
plan 15400 37000
[ "$(cat planned)" = 37005 ]
plan 17200 37000
[ "$(cat planned)" = 37005 ]
plan 20000 37000
[ "$(wc -l <planned)" = 2 ]
echo 'PASS incumbent, region diversity, rotation, 30/60 min cooldown and recovery'
# Short transfers and new connections must not inflate byte deltas.
sed -n '/^measure(){/,/^}/p' "$p/../codex/cycle.sh" >measure
cat >>measure <<'DATA'
sample_bytes(){
 if [ -e second ]; then printf 'stable\t2500042\nnew\t90000000\n'; else touch second; printf 'stable\t42\nclosed\t99\n'; fi
}
cur='test node'
measure
DATA
busybox sh measure
awk -F'\t' 'NF!=3 || $3!="@test node" || $2<5 || $2>10.2 {exit 1}' traffic
echo 'PASS passive throughput with new and closed connections excluded'
printf 'one\ntwo\n' >names
printf '37000\n37001\n' >picks
printf '37000 JP 0.300\n37001 US 0.300\n' >ranked
: >history
for v in 100 500; do printf '%s\t%s\t@one\n%s\t300\t@two\n' "$(date +%s)" "$v" "$(date +%s)" >>history; done
busybox sh "$p/score.sh"
[ "$(head -1 quality)" = '37001 US 0.300' ]
echo 'PASS less jitter wins equal latency'
# Exercise the scheduler with a failing worker and an unpaired final port.
sed -n '/^wait_pair(){/,/^# One retry/p' "$p/../codex/cycle.sh" >pair
cat >one.sh <<'DATA'
#!/bin/sh
echo "+ $1" >>log
sleep 0.1
echo "- $1" >>log
[ "$1" != 37001 ]
DATA
chmod +x one.sh
for count in 1 2 5 6; do
 : >log
 awk -v n="$count" 'BEGIN{for(i=0;i<n;i++)print 37000+i}' >picks
 B=$t cur=REJECT busybox sh -eu pair
 awk -v n="$count" '$1=="+"{if (++run>2 || seen[$2]++) exit 1; starts++} $1=="-"{run--}END{if(run || starts!=n)exit 1}' log
done
echo 'PASS at most two workers, worker failure, tail and full batch'
