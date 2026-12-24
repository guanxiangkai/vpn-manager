#!/bin/sh
# One-shot ASUS Software Center preflight. Print only status, never install a service.
PATH=/sbin:/usr/sbin:/bin:/usr/bin
export PATH
echo "VPNCHECK begin v1"
for name in iptables iptables-save ip6tables dropbear cru flock sha256sum; do
    if command -v "$name" >/dev/null 2>&1; then echo "VPNCHECK $name present"; else echo "VPNCHECK $name missing"; fi
done
for f in /jffs/scripts/firewall-start /jffs/scripts/openvpn-event /jffs/scripts/services-start; do
    if [ -x "$f" ]; then state=executable; elif [ -e "$f" ]; then state=present; else state=absent; fi
    echo "VPNCHECK $f $state"
done
if [ -d /sys/class/net/tun11 ]; then echo "VPNCHECK tun11 present"; else echo "VPNCHECK tun11 absent"; fi
for table in /proc/net/tcp /proc/net/tcp6; do
    [ -r "$table" ] || continue
    awk '$4=="0A" && $2 ~ /:0016$/ {
        addr=$2; sub(/:.*/, "", addr)
        if(addr ~ /^0+$/) wild++
        else if(addr=="0132A8C0") lan++
        else scoped++
    } END {print "VPNCHECK", FILENAME, "ssh wildcard=" wild+0, "lan=" lan+0, "other=" scoped+0}' "$table"
done
if command -v iptables-save >/dev/null 2>&1; then
    iptables-save -t filter 2>/dev/null | awk '
        /^:INPUT / && ($2=="ACCEPT" || $2=="DROP") {print "VPNCHECK INPUT policy", $2}
        /^-A INPUT / {
            n++
            iface="any"; port="any"; verdict="chain"; src="any"; related=0
            for(i=3;i<NF;i++) {
                val=$(i+1)
                if($i=="-i") iface=(val=="tun11" || val=="br0" ? val : "other")
                if($i=="-s") src=(val=="10.77.49.1/32" ? "relay" : "restricted")
                if($i=="--dport" || $i=="--dports") port=(val ~ /(^|,)(22|8443)(,|$)/ ? "management" : "other")
                if($i=="-j" && val ~ /^(ACCEPT|REJECT|DROP|RETURN)$/) verdict=val
                if($i=="--ctstate" || $i=="--state") related=1
            }
            if((iface=="tun11" || port=="management" || (iface=="any" && port=="any" && verdict!="chain")) && n<=180)
                print "VPNCHECK input", n, iface, src, port, verdict, "state=" related
        } END {print "VPNCHECK INPUT count",n+0}'
fi
echo "VPNCHECK end"
exit 0
