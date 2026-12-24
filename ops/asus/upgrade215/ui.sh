#!/bin/sh
set -eu
cd "${1:-/koolshare}"
P=/tmp/ax215/panel.html
[ -s "$P" ]
for f in webs/Module_mc3_dashboard.asp mc3/dashboard/mc3/index.html; do
 grep -q 'id="groupSearchHint"' "$f"
 sed -i -e '/id="groupSearchHint"/r /tmp/ax215/panel.html' \
 -e "s/if(active)themeApplyPackage(active,false)/if(active)themeApplyDefault('light',true)/g" \
 -e "s/themeRead('mc3.theme')==='light'?'light':'dark'/'light'/g" \
 -e 's/^function themeApplyPackage(pkg,persist=true){/function themeApplyPackage(pkg,persist=true){if(pkg.dark)return themeApplyDefault("light",true);/' \
 -e "s/const target=mode==='light'?'light':'dark'/const target='light'/g" "$f"
 grep -q 'id="axPanel"' "$f"
done
sed -i 's/prefers-color-scheme: dark/prefers-color-scheme: no-dark-mode/g;s/color-scheme:light dark/color-scheme:light/g' webs/Module_mc3_mobile.asp
for f in webs/Module_mc3*.asp mc3/dashboard/mc3/index.html;do
 cat >>"$f" <<'LIGHT'
<style id="axLight">
:root,body{color-scheme:light!important;background:#f5f7fb!important;color:#1c3045!important}
aside,.graph,pre,main,.appbar,#axPanel article,.zp-net{background:#fff!important;color:#1c3045!important;border-color:#dbe3ed!important}
aside a,aside button,#menu button,.graph small,main small,#enterPanel{color:#244663!important}
#menu button.active,#menu button:hover{background:#e4efff!important;color:#1456ab!important}
#theme{display:none!important}
</style>
LIGHT
done
echo '<style>main p,main a,main a:last-child{color:#354e6b}main a:first-of-type{color:white}</style>' >>webs/Module_mc3.asp
for f in webs/Module_mc3_dashboard.asp mc3/dashboard/mc3/index.html; do
 cat /tmp/ax215/space.html >> "$f"
done
