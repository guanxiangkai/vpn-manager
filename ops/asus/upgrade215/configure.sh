#!/bin/sh
set -eu
umask 077
cd /tmp/ax215
M=/koolshare/mc3
mkdir -p "$M/yaml_bak/VPN_MC3"
cp fresh/AP1 fresh/AP2 "$M/yaml_bak/VPN_MC3/"
cp profile "$M/yaml_bak/AX_AUTO.yaml"
cp approved "$M/conf/ax-approved.yaml"
echo AX_AUTO > "$M/yaml_bak/yamls.txt"
./ui.sh
for key in quota health storage;do ln -sf "/tmp/upload/ax-$key.json" "$M/dashboard/mc3/ax-$key.json"; done
for kv in set_yamlsel_start=AX_AUTO nokpacl_method=2 nokpacl_ip_1=192.168.50.40 nokpacl_name_1=Mac nokpacl_mode_1=1 nokpacl_port_1=all nokpacl_default_mode=0 nokpacl_default_port=all ipt_closeproxy_sw=1 ipt_proxyrouter_sw=0 ipt_proxyiot_sw=0 ipt_ipv6_sw=0 ipt_tproxy_type=udp dns_cleardns_sw=0 dns_proxydns_sw=0 dns_dnshijack_sw=0 dns_coverage_sw=1 dns_type=rh set_mixport_sw=0 set_mcp_sw=0 set_interval_sw=0 set_interval_val=180 set_tolerance_sw=0 set_tolerance_val=100;do dbus set "mc3_$kv"; done
dbus set "mc3_set_dashboard_password=$(cat /proc/sys/kernel/random/uuid)"
dbus set mc3_enable=1
sh /koolshare/scripts/mc3_clash_config.sh restart || [ -n "$(pidof clash)" ]
cp storage.sh /jffs/axapps/storage.sh
chmod 700 /jffs/axapps/storage.sh
/jffs/axapps/storage.sh
cru a AXStorage '*/2 * * * * /jffs/axapps/storage.sh'
grep -q AXStorage /jffs/scripts/services-start || echo "cru a AXStorage '*/2 * * * * /jffs/axapps/storage.sh'" >>/jffs/scripts/services-start
cp late.sh /jffs/axapps/late.sh
chmod 700 /jffs/axapps/late.sh
grep -q 'axapps/late.sh' /jffs/scripts/post-mount || echo '/jffs/axapps/late.sh "$1" >/dev/null 2>&1 &' >> /jffs/scripts/post-mount
