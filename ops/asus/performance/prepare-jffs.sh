#!/bin/sh
# Produce a candidate on stdout only. Never change the running installer.
set -eu
[ "$#" = 1 ] && [ -s "$1" ] || exit 2
awk '
/^jffs_space\(\)[[:space:]]*\{/ {inside=1; blocks++}
inside && /^}/ {inside=0}
inside && /^[[:space:]]*local JFFS_AVAL=\$\(df \| grep -w "\/jffs" \| awk \x27\{print \$4\}\x27\)[[:space:]]*$/ {
 hits++
 print "\tlocal JFFS_AVAL=$(df -k /jffs | awk \x27$NF==\"/jffs\" && $(NF-2) ~ /^[0-9]+$/ {n++; v=$(NF-2)} END {print (n==1 ? v : 0)}\x27)"
 next
}
{print}
END {if (blocks!=1 || hits!=1 || inside) exit 3}
' "$1"
