#!/bin/sh
set -eu
cd "$(dirname "$0")"
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
mkdir -p "$t/axquality/scripts" "$t/axquality/webs"
echo hnd >"$t/axquality/.valid"
cp install.sh "$t/axquality/"
cp ../codex/cycle.sh ../codex/one.sh monitor.sh score.sh speed.sh score.awk flush.sh "$t/axquality/scripts/"
echo '<!doctype html><title>AX quality</title><p>Local quality history</p>' >"$t/axquality/webs/Module_axquality.asp"
tar -C "$t" -czf /tmp/axquality.tar.gz axquality
sha256sum /tmp/axquality.tar.gz
