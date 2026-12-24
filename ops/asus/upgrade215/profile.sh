#!/bin/sh
set -eu
umask 077
cd /tmp/ax215
Y=mc3/bin32/yq
echo 'proxy-providers:' >profile
echo 'proxies:' >raw
for p in AP1 AP2; do
 prefix=A; [ "$p" = AP1 ] || prefix=B
 cat >>profile <<END
  $p:
    type: http
    url: $(cat fresh/$p.url)
    path: ./yaml_bak/VPN_MC3/$p
    interval: 86400
    proxy: DIRECT
    header:
      User-Agent: [clash.meta]
    override:
      additional-suffix: ' [$p]'
      udp: true
      additional-prefix: '$prefix '
END
 "$Y" ".proxies | .[].name |= \"$prefix \" + . + \" [$p]\" | .[].udp = true" "fresh/$p" >>raw
done
cat >>profile <<'END'
  Checked:
    type: file
    path: ./conf/ax-approved.yaml
    health-check:
      enable: false
proxy-groups:
  - name: CODEX
    type: select
    proxies: [REJECT]
    use: [Checked]
rules:
  - IP-CIDR,8.159.154.136/32,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - DOMAIN-SUFFIX,cn,DIRECT
  - DOMAIN-SUFFIX,openai.com,CODEX
  - DOMAIN-SUFFIX,chatgpt.com,CODEX
  - GEOIP,CN,DIRECT
  - MATCH,CODEX
END
"$Y" '.proxies[].name' raw >names
cmp names /tmp/ax-codex/names
awk 'NR==FNR {s[$0]=1;next} FILENAME==ARGV[2] {if ($0 in s) keep[FNR]=1;next} /^- /{i++} !i || keep[i]' /tmp/ax-codex/eligible names raw >approved
"$Y" '.proxies[].name' approved |sort > eligible
cmp eligible /tmp/ax-codex/eligible
cp /tmp/ax-codex/selected selected
grep -Fxq "$(cat selected)" eligible
mkdir -p conf yaml_bak/VPN_MC3
cp approved conf/ax-approved.yaml
cp fresh/AP1 fresh/AP2 yaml_bak/VPN_MC3/
cp mc3/clash/Geo*.dat .
cat profile mc3/yaml_basic/head.yaml mc3/yaml_dns/redirhost.yaml >test.yaml
mc3/bin32/clash -t -d "$PWD" -f "$PWD/test.yaml" >verify.log 2>&1
echo OK
