#!/bin/sh
set -eu
umask 077
cd /tmp/ax-codex
M=/koolshare/mc3
for dir in yaml_use yaml_bak; do
 cp -p "$M/$dir/AX_AUTO.yaml" "$dir.prev"
 grep -qF 'use: [AP1, AP2]' "$dir.prev"
 sed -e '/^proxy-groups:/i\  Checked:\n    type: file\n    path: ./conf/ax-approved.yaml\n    health-check:\n      enable: false
' -e 's/use: \[AP1, AP2\]/use: [Checked]/' "$dir.prev" >"$dir.next"
 grep -q 'MATCH,CODEX' "$dir.next"
done
"$M/bin/clash" -t -d "$M" -f "$PWD/yaml_use.next" >verify2.log 2>&1
