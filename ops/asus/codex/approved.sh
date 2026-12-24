#!/bin/sh
# Build the only selectable pool from the same proxy definitions used for probes.
set -eu
umask 077
cd /tmp/ax-codex
[ -s ranked ] || exit 1
awk 'NR==FNR {ok[$1]=1;next} /^- /{i++} !i || ok[i+36999]' ranked probe.yaml > approved.yaml
Y=/koolshare/mc3/bin/yq
"$Y" '.proxies[].name' approved.yaml | sort > eligible
awk 'NR==FNR {ok[$1]=1;next} (FNR+36999) in ok' ranked names | sort > expected
cmp -s expected eligible
[ "$(wc -l <eligible)" = "$(wc -l <ranked)" ]
target=/koolshare/mc3/conf/ax-approved.yaml
if ! cmp -s approved.yaml "$target"; then
 cp approved.yaml "$target.new"
 chmod 600 "$target.new"
 mv "$target.new" "$target"
fi
rm -f approved.yaml
