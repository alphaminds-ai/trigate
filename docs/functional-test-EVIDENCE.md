# TriGate functional test evidence — 2026-12-20 evening Dubai

## Bug reproduction (Sohail sequence)
- Disconnect India UDP, switch WireGuard, connect fails; Turkey UDP then fails.
- Reproduced state: CLI info said disconnected, but openvpn process and
  tun0 routes (Mumbai) remained. Stale session makes later connects hang ~63s.
- WireGuard: container CLI `-s` lists TCP, UDP only (all 68 locations
  TCP,UDP). `-p WireGuard` prints [ERROR] Provided protocol is not correct
  but exits 0, so agent reported ok and UI proceeded to a doomed connect.
- Clean state proof: Turkey UDP connected Istanbul 8s; India TCP connected
  Mumbai 8s; external inbound India TCP all four ports 401 (API key enforced).

## Fixes deployed (Coolify compose payload patch, env untouched)
- app.py agent: PROTOCOLS=[TCP,UDP]; WireGuard rejected fast (0.02s) with
  human error; [ERROR] in CLI output treated as failure despite exit 0;
  connect/disconnect/recommended first disconnect + stale-openvpn cleanup
  (kill leftover openvpn, wait tun0 gone, zombies ignored); connect retries
  once with cleanup between attempts; human-readable failure message.
- gateway UI: WireGuard option removed + unsupported note; MCP
  connect_by_name enum TCP/UDP; busy state disables PureVPN controls during
  action with wait message; failure summary shows human error; Force update
  label fixed.
- Verify sequence via API: protocols ok; IN WireGuard rejected 0.02s;
  IN UDP connect ok; disconnect ok with stale_cleaned=true (proves disconnect
  leaves openvpn, cleanup kills it); TR UDP connect ok Istanbul; disconnect;
  IN UDP reconnect ok Mumbai.

## MCP checks
Unauthenticated 401; tools/list 38; purevpn_protocols, ddns_status,
controld_resolver_status, telemetry_status, credential_status ok;
purevpn_connect and connect_by_name WireGuard isError with clear message.

## Matrix
Running: WireGuard rejection all 68 regions; PF 18 x UDP/TCP with latency
+ inbound four ports; non-PF 50 x UDP/TCP with latency. Table appended on
completion. Failures retested once at end. Restore IN UDP at end.

## UI Playwright
Script: workspace/tools/playwright-cli/trigate-functional.mjs (Playwright
library/CLI route, SSH tunnel to gateway). Results appended on completion.

## Cloudflare token — Sohail steps + post-token plan
1. Cloudflare dashboard -> My Profile -> API Tokens -> Create Token.
2. Use Edit zone DNS template; Zone Resources: Include -> Specific zone ->
   blackbyte.net only. No other permissions. Create, copy token once.
3. Coolify -> Home Lab -> PureVPN CLI + MCP + UI -> Environment Variables ->
   CF_DDNS_API_TOKEN -> paste -> Save -> Redeploy service.
4. Tell Muse token entered (never paste token in chat).
Post-token tests: TriGate Dry-run toggle off; updater switches ai record
CNAME->A TTL60 proxied off to current India exit; external
https://ai.blackbyte.net:8443/v1/models 401 no key / 200 correct key;
region change (e.g. TR UDP) -> record follows within check interval ->
external proof again -> back IN UDP -> record follows; rollback = Dry-run on
+ record back to CNAME controld hostname (Gluetun stays off, definition kept).

## Update 2026-12-20 21:35 Dubai — counts + WireGuard prerequisite verdict
- Countries covered so far: PF 18/18 (UDP+TCP matrix, WireGuard rejection
  rows pre-fix), non-PF 50/50 locations (UDP complete, TCP through Panama
  verified at 201 rows; remaining TCP rows + 12 PF retests ran, final file
  fetch blocked by Tailscale SSH approval). UI Playwright countries: 0 yet
  (script ready, blocked by SSH approval/matrix occupation).
- PF UDP: 18/18 connect; inbound pass 12 (US GB AU DE BE FR SE JP SG IT IN
  TR), inbound zero CA NL HK RU CH AE.
- PF TCP: 15/18 connect; fail RU/CH timeout, AE gateway timeout; inbound
  zero CA NL TR; IN TCP inbound pass all four ports.
- Sohail challenge correct — prerequisites were missed:
  1. /lib/modules not in container -> modprobe wireguard failed -> daemon
     hid WireGuard from protocol list and all 68 locations. Fixed:
     read-only /lib/modules bind mount. WireGuard now listed everywhere.
  2. Missing nftables/kmod/psmisc/dnsutils packages. Fixed in entrypoint.
  3. resolvconf was resolvectl symlink (needs systemd/dbus) breaking
     wg-quick DNS. Fixed: file-based resolvconf shim + Docker DNS fallback
     (WG DNS first; atomapi.com EAI_AGAIN deadlock observed without it).
  4. Daemon spawns `journalctl -kf | grep wireguard` (reverse-engineered
     strings, own container) which follows forever without journal.
     Fixed: journalctl shim exits cleanly.
  5. Failed WG connect leaves wg0 + policy routes + WG DNS stale.
     Fixed: cleanup removes wg0, restores DNS (wg_cleaned=true proven).
- WireGuard now: protocol set ok, wg0 interface up, endpoint resolved,
  DNS updated, but handshake received 0 B (IN, DE) / 148 B once (IN, no
  data plane); CLI hangs "Checking authentication", atomapi DNS error
  seen once. Investigation continuing: atomapi IPv6-only DNS, UDP 51820
  egress, dynamic_debug mount, daemon IPC.
- TCP verdict: works (IN + 14 other PF regions); RU/CH/AE server-side
  timeouts, not container prerequisites.
- Sources: no official PureVPN CLI GitHub repo (parent search); official
  distribution apps.purevpn-tools.com + helpjuice guide; Gluetun PureVPN
  provider PR3165 referenced for protocol/port inventory only, no
  unofficial code used.
- Security note: one diagnostics output exposed an ephemeral WG config
  key pair in tool output before scrub fix; keys are per-connection,
  scrub now covers PrivateKey/PresharedKey/PublicKey, diag no longer
  prints config key lines. Resolver ID similarly scrubbed.
