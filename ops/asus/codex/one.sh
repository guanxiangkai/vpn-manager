#!/bin/sh
set -eu
umask 077
cd /tmp/ax-codex
n=$1
test "$n" -ge 37000 && test "$n" -lt 37250 || exit 1
expected=$(awk -v n="$n" '$1==n {print $2}' region-map)
case "$expected" in [A-Z][A-Z]) ;; *) exit 1;; esac
p=http://127.0.0.1:$n
cc=$(curl -fsS -x "$p" --max-time 6 https://chatgpt.com/cdn-cgi/trace 2>/dev/null | sed -n 's/^loc=\([A-Z][A-Z]\)$/\1/p')
[ "$cc" = "$expected" ] || exit 1
r=$(curl -s -x "$p" --max-time 7 https://chatgpt.com/backend-api/codex/models -o /dev/null -w '%{http_code} %{content_type} %{time_starttransfer}') || exit 1
case "$r" in '401 application/json'*) ;; *) exit 1;; esac
printf '%s %s %s\n' "$n" "$cc" "${r##* }" > "result.$n"
