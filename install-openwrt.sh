#!/bin/sh
# Fresh installation of the separate LanunVPN web console; no VPN start or firewall edits.
set -eu
umask 077
PKG=lanunvpn-router_5.6.9-1_all.ipk
SHA=ad2584d35297b520ccb192fae43a1217f6fa2241515d1bbc7740ad5db76752bb
REPOSITORY=tuan-faris/lanunvpn-openwrt
fail(){ echo "LanunVPN: $*" >&2; exit 1; }
case "${1:-}" in --check) check=1;; '') check=0;; *) fail 'Usage: install-openwrt.sh [--check]';; esac
command -v opkg >/dev/null 2>&1 || fail 'This build is an opkg/IPK package. APK-based OpenWrt is not supported yet.'
[ -e /etc/openwrt_release ] || fail 'OpenWrt required.'
for tool in curl sha256sum ip awk netstat tar gzip; do command -v "$tool" >/dev/null 2>&1 || fail "Missing tool: $tool"; done
lan_ip=$(ip -4 addr show dev br-lan 2>/dev/null | awk '/inet / {if($2~/\/24$/){sub(/\/24$/,"",$2); print $2}}')
printf '%s\n' "$lan_ip" | awk -F. 'NF==4 && $1~/^[0-9]+$/ && $2~/^[0-9]+$/ && $3~/^[0-9]+$/ && $4~/^[0-9]+$/ && $2<=255 && $3<=255 && $4>=1 && $4<=254 && ($1==10 || ($1==172 && $2>=16 && $2<=31) || ($1==192 && $2==168)){n++}END{exit !(NR==1&&n==1)}' || fail 'Requires one private IPv4 /24 address on br-lan.'
if command -v nft >/dev/null 2>&1 && nft list table inet fw4 >/dev/null 2>&1; then firewall=nftables
elif command -v fw3 >/dev/null 2>&1 && command -v iptables >/dev/null 2>&1 && command -v ip6tables >/dev/null 2>&1; then firewall=iptables
else fail 'Unsupported firewall stack; requires fw3 or fw4.'; fi
if [ -e /etc/lanunvpn ] || [ -e /usr/libexec/lanunvpn-independent ] || [ -e /usr/share/lanunvpn ]; then [ -f /etc/lanunvpn/.package-managed ] || fail 'Existing manual/legacy installation; use the migration procedure instead.'; fi
printf 'Router: %s | firewall: %s | LAN: %s | package: %s\n' "$(uname -m)" "$firewall" "$lan_ip" "$PKG"
[ "$check" = 0 ] || exit 0
[ "$(id -u)" = 0 ] || fail 'Run as root.'
lock=/tmp/lanunvpn-package-install.lock; mkdir "$lock" || fail 'Another installation is running.'
stage=''; trap '[ -z "$stage" ] || rm -rf "$stage"; rmdir "$lock" 2>/dev/null || true' EXIT
stage=$(mktemp -d /tmp/lanunvpn-install.XXXXXX)
url="https://raw.githubusercontent.com/$REPOSITORY/main/dist/$PKG"
curl -q --proto '=https' --proto-redir '=https' --noproxy '*' -fLsS --connect-timeout 15 --max-time 120 --max-filesize 1048576 "$url" -o "$stage/$PKG" || fail 'Package download failed.'
printf '%s  %s\n' "$SHA" "$stage/$PKG" | sha256sum -c - || fail 'SHA256 verification failed.'
# Dependencies come from the router's configured, signed feeds; no foreign firmware binaries.
opkg update || fail 'Could not refresh firmware feeds.'
opkg --noaction install "$stage/$PKG" || fail 'Firmware dependencies unavailable or incompatible.'
opkg install "$stage/$PKG" || fail 'Package install failed.'
opkg status lanunvpn-router | grep -q 'Version: 5.6.9-1' || fail 'Package verification failed.'
echo "Open http://$lan_ip:10101/ (trusted LAN only). Import a node, then Start VPN."
