#!/bin/sh
set -eu
umask 077
cd /tmp/ax-codex
n=$1
test "$n" -ge 37000 && test "$n" -lt 37250 || exit 1
p=http://127.0.0.1:$n
cc=$(curl -fsS -x "$p" --max-time 6 https://chatgpt.com/cdn-cgi/trace 2>/dev/null | sed -n 's/^loc=\([A-Z][A-Z]\)$/\1/p')
case " AL DZ AF AX AD AO AG AR AM AW AU AT AZ BS BH BD BB BE BZ BM BJ BT BO BA BW BR BN BG BF BI CV KH CM CA KY CF TD CL CO KM CG CD CR CI HR CY CZ DK DJ DM DO EC EG SV GQ ER EE SZ ET FO FJ FI FR GF PF TF GA GM GE DE GH GR GD GL GT GP GN GW GY HT VA HN HU IS IN ID IQ IE IL IT JM JP JO KZ KE KI KW KG LA LV LB LS LR LY LI LT LU MG MW MY MV ML MT MH MQ MR MU YT MX FM MD MC MN ME MA MZ MM NA NR NP NL NC NZ NI NE NG MK NO OM PK PW PS PA PG PY PE PH PL PT QA RE RO RW BL SH KN LC MF PM VC WS SM ST SA SN RS SC SL SG SK SI SB SO ZA KR SS ES LK SR SE CH SD SJ TW TJ TZ TH TL TG TO TT TN TR TM TV UG AE GB US UY UZ VU VN WF YE ZM ZW " in *" $cc "*) ;; *) exit 1;; esac
[ -n "$cc" ] || exit 1
r=$(curl -s -x "$p" --max-time 7 https://chatgpt.com/backend-api/codex/models -o /dev/null -w '%{http_code} %{content_type} %{time_starttransfer}') || exit 1
case "$r" in '401 application/json'*) ;; *) exit 1;; esac
printf '%s %s %s\n' "$n" "$cc" "${r##* }" > "result.$n"
