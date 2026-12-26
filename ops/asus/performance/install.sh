#!/bin/sh
set -eu
umask 077
cd /tmp/axquality/scripts
b=/jffs/axapps/codex
d=/tmp/ax-codex
[ -d "$d" ] && [ -d "$b" ] || exit 1
[ "$(md5sum "$b/cycle.sh" | cut -d' ' -f1)" = bd74322941ddc5ecb681f0d5d29f1b73 ] || { echo "Existing cycle differs, stopping"; exit 1; }
for f in *.sh; do sh -n "$f"; done
for f in score.awk speed.sh score.sh monitor.sh flush.sh cycle.before-quality one.before-quality; do
 [ ! -e "$b/$f" ] || exit 1
done
if cru l | grep -Eq 'AXSample|AXFlush'; then exit 1; fi
echo "Checking AXAPPS mount and UUID"
sh ./flush.sh
echo "USB ready, acquiring cycle lock"
exec 7>"$d/run.lock"
flock -n 7 || { echo "Probe is running, retry after it completes"; exit 1; }
cp -p "$b/cycle.sh" "$b/cycle.before-quality"
cp -p "$b/one.sh" "$b/one.before-quality"
rollback(){
 cru d AXSample || :
 cru d AXFlush || :
 mv "$b/cycle.before-quality" "$b/cycle.sh"
 mv "$b/one.before-quality" "$b/one.sh"
 rm -f "$b/speed.sh" "$b/one.new" "$b/monitor.sh" "$b/flush.sh" "$b/score.sh" "$b/score.awk" "$b/cycle.new"
}
trap rollback EXIT
cp monitor.sh flush.sh speed.sh score.sh score.awk "$b/"
cp one.sh "$b/one.new"
chmod 700 "$b/one.new"
cp cycle.sh "$b/cycle.new"
chmod 700 "$b/speed.sh" "$b/monitor.sh" "$b/flush.sh" "$b/score.sh" "$b/cycle.new"
echo "Registering sampling and archive jobs"
cru a AXSample "*/5 * * * * $b/monitor.sh"
cru a AXFlush "7,37 * * * * $b/flush.sh"
cru l | grep -q AXSample
cru l | grep -q AXFlush
mv "$b/one.new" "$b/one.sh"
cmp -s "$b/one.sh" one.sh
mv "$b/cycle.new" "$b/cycle.sh"
cmp -s "$b/cycle.sh" cycle.sh
trap - EXIT
echo "AXSample AXFlush schedule readback OK"
echo "AX quality installed for current boot. No network restart."
