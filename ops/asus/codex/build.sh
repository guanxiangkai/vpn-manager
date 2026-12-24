#!/bin/sh
set -eu
umask 077
cd /koolshare/mc3
D=/tmp/ax-codex
for dir in yaml_bak yaml_use; do
 f=$dir/AX_AUTO.yaml
 cp -p "$f" "$D/$dir.prev"
 awk '/^proxy-groups:/{skip=1; print "proxy-groups:\n  - name: CODEX\n    type: select\n    proxies: [REJECT]\n    use: [AP1, AP2]";next} /^rules:/{skip=0} !skip' "$f" >"$D/$dir.next"
 sed -i 's/,AUTO$/,CODEX/' "$D/$dir.next"
 grep -q 'MATCH,CODEX' "$D/$dir.next"
done
bin/clash -t -d /koolshare/mc3 -f "$D/yaml_use.next" > "$D/verify.log" 2>&1
for file in dashboard/mc3/index.html ../webs/Module_mc3_dashboard.asp; do
 name=${file##*/}
 [ "$(grep -c 'id="zpNet"' "$file")" = 1 ]
 cp -p "$file" "$D/$name.prev"
 sed '/id="groupSearchHint"/r /tmp/ax-codex/panel.html' "$file" >"$D/$name.next"
 [ "$(grep -c 'id="axPanel"' "$D/$name.next")" = 1 ]
done
