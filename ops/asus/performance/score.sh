#!/bin/sh
set -eu
umask 077
base=$(dirname "$0")
touch history
: >observations
awk -v ts="$(date +%s)" -f "$base/score.awk" names picks ranked FS='	' history > scores
sort -n scores | cut -d' ' -f2- > quality
[ "$(wc -l <quality)" = "$(wc -l <ranked)" ] || exit 1
cat history observations | tail -n 2880 >history.new
mv history.new history
cat observations >>queue
tail -n 480 queue >queue.new
mv queue.new queue
