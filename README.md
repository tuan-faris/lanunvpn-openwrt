# LanunVPN Router · 5.6.9

Standalone OpenWrt web console at `http://<router-LAN-IP>:10101/`. Compact responsive dashboard, primary VPN with optional GhostChain secondary exit, five public subscription sources (Au1rxx, Flaafix, Proxifly, IPLocate, Mehdirzfx), node import including base64/v2rayNG, DNS ad blocking, and opt-in automatic start/failover. Cloudflare WARP has been removed.

## Compatibility — initial portable release

- OpenWrt using **opkg/IPK**, with `br-lan` and exactly one private IPv4 `/24` address. The LAN address is recorded at installation; if it changes, stop the VPN and rerun package installation before starting the console again.
- firewall4/nftables or firewall3/iptables. The latter supports TCP/DNS compatibility mode only; full TCP/UDP/IPv6 routing needs nftables TPROXY and compatible primary node. Public secondary exits use compatibility mode (public non-DNS UDP and IPv6 blocked to prevent bypass).
- Core binaries are **not embedded**. Xray and sing-box (>=1.12) must be available in your firmware's signed feeds. STRXCore is optional if installed independently; it remains the default when available, otherwise UI selects Xray. Custom HTTPUpgrade support depends on the chosen core, and a generic Xray server may reject custom payloads.
- Package architecture `all` means the application contains scripts/HTML only; it does not imply every CPU, vendor firmware or flash/RAM configuration has compatible core packages. AW1000 was the original development target. This portable package has passed source-level tests, not a fresh installation test on every router. APK-only firmware is not included in this initial IPK build.
- Console has **no password** as requested; trusted private LAN only. Do not expose port 10101 to WAN, bridge guest/IoT networks to it, or forward it to the internet. Plain HTTP does not protect node credentials from local network interception. Public VPN nodes are untrusted and may expire; country listings are candidates, verified on connection, not uptime guarantees. DNS ad block cannot reliably remove YouTube in-video ads.

## Install on a new compatible router

Download the installer from the public repository (no GitHub token required):

```sh
curl -fsSL https://raw.githubusercontent.com/tuan-faris/lanunvpn-openwrt/main/install-openwrt.sh -o /tmp/install-lanunvpn.sh
sh /tmp/install-lanunvpn.sh --check
sh /tmp/install-lanunvpn.sh
```

1. Review `install-openwrt.sh` (includes package SHA256). Run `sh install-openwrt.sh --check` first if desired. Then run it as root. It uses signed OpenWrt package feeds for dependencies and refuses known incompatible or conflicting installations. It does not start VPN or alter firewall at install time. Existing independent or legacy installations are not overwritten.
2. Browse `http://<router-LAN-IP>:10101/` and import your own primary node. If needed choose Xray or independently installed STRXCore. Start VPN. Choose optional secondary only after the primary connects.
3. Use **Stop VPN** before removing/upgrading or changing other routing software. Do not run two transparent proxy controllers together.

Offline IPK: `dist/lanunvpn-router_5.6.9-1_all.ipk`, verify `dist/SHA256SUMS`, then `opkg install /tmp/lanunvpn-router_5.6.9-1_all.ipk` with compatible dependencies already installed.

## Existing AW1000 5.6.8 manual installations

The separate `dist/lanunvpn-5.6.8-to-5.6.9.tar.gz` upgrades the exact original source hashes in place. Extract to a new temporary directory and run `sh upgrade.sh` as root; it fails safely if the installed hashes do not match, if the VPN is using WARP, or if a switch is in progress. Only the UI/backend and subscription module are replaced. Existing nodes, primary VPN, routing and GhostRoute remain unchanged. WARP local profile/account files are deleted after successful validation. Do not install the fresh IPK on top of a manually installed version.

## Reproducible build

Run `python3 packaging/build.py`. Linux shell scripts and Lua/JavaScript tests are in `tests/` (Node.js and Lua required; browser test requires Chromium with Playwright). The archive includes only versioned application files; no device data, nodes, credentials, or downloaded core binaries.
