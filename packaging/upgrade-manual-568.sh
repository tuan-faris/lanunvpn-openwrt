#!/bin/sh
# Upgrade the exact 5.6.8 independently installed router; no firewall/core restarts.
set -eu
umask 077
cd "$(dirname "$0")"
P=/usr/libexec/lanunvpn-independent; W=/usr/share/lanunvpn/www/index.html; D=/etc/lanunvpn; R=/tmp/lanunvpn
fail(){ echo "LanunVPN: $*" >&2; exit 1; }
verify(){ printf '%s  %s\n' "$2" "$1" | sha256sum -c - >/dev/null || fail "Checksum mismatch: $1"; }
verify "$P/backend.lua" 1b473783bbdca9a9fd6f64a44ef5fd3bca98bd86dbf9c6b2dcb13b73e51e7db2
verify "$P/subscription.lua" fbbf65d1215c5076c37d4cc2ce494d4509cf562481756e7268e4c3e9730a9fe5
verify "$W" a66f855e06e25dd6243f2fd7d70210dc7a921494b60004301fa0c64aed91ce34
verify lib/backend.lua 8f8c1b44dc834a84c3e291d8c077763c114cb330f033446260a3667f505f3091
verify lib/subscription.lua 72ba76ccf902fbf6503b1519a6a87ec290362b9995756c917ce58c12968982c6
verify www/index.html 2e62df7a82198f4a46038b39c2845357479d9ed97f99950a6d85f52783f1ea1e
lua -e 'assert(loadfile("lib/backend.lua"));assert(loadfile("lib/subscription.lua"))'
mkdir "$R/action.lock" || fail 'Router busy; retry shortly.'
B="$P/backup-5.6.8-$(date +%s)"; changed=0
cleanup(){ rc=$?; trap - EXIT HUP INT TERM; if [ "$changed" = 1 ]; then cp -p "$B/backend.lua" "$P/backend.lua"; cp -p "$B/subscription.lua" "$P/subscription.lua"; cp -p "$B/index.html" "$W"; echo 'Rolled back code.'; fi; rm -f "$P/backend.lua.next" "$P/subscription.lua.next" "$W.next"; rmdir "$R/action.lock" 2>/dev/null || true; exit "$rc"; }
trap cleanup EXIT; trap 'exit 1' HUP INT TERM
[ ! -e "$R/switch.guard" ] && [ ! -e "$R/route.deadline" ] || fail 'Switch or trial active.'
if [ -f "$D/automation.json" ] && [ "$(jsonfilter -i "$D/automation.json" -e '@.global_exit.source' 2>/dev/null || true)" = WARP ]; then fail 'Remove selected WARP secondary from dashboard before upgrade.'; fi
mkdir -m 700 "$B"
cp -p "$P/backend.lua" "$P/subscription.lua" "$B/"; cp -p "$W" "$B/index.html"
cp lib/backend.lua "$P/backend.lua.next"; chmod 700 "$P/backend.lua.next"
cp lib/subscription.lua "$P/subscription.lua.next"; chmod 700 "$P/subscription.lua.next"
cp www/index.html "$W.next"; chmod 644 "$W.next"
changed=1
mv "$P/subscription.lua.next" "$P/subscription.lua"; mv "$P/backend.lua.next" "$P/backend.lua"; mv "$W.next" "$W"
S=$(lua "$P/backend.lua" status); [ "$(printf '%s' "$S" | jsonfilter -e '@.version')" = '5.6.9-openwrt' ] || fail 'Backend failed validation.'
changed=0
# WARP removed at owner's request; do not include its secrets in the backup.
rm -f "$D/warp.conf" "$D/warp-account.toml"
echo "LanunVPN 5.6.9 installed; WARP removed; no VPN/firewall restart. Backup: $B"
