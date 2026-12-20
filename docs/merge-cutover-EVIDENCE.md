# TriGate merge/cutover evidence — 2026-12-20

Package: one Coolify service `PureVPN CLI + MCP + UI`
(wxxsb9fra1fmzfe3dr1r5bg7), containers sharing the PureVPN network
namespace where technically required (purevpn-cli, ddns, controld,
forwarder1-4) plus gateway + mcp-ui on the coolify network. Literal
single container is unsafe/impossible: PureVPN daemon, ctrld (no shell
in upstream image, glibc binary), and the UI/MCP each need separate
process supervision; presented as one package/service, one dashboard,
one MCP endpoint, one package token.

Dashboard (tailnet only): https://alphaminds.tail20c2b.ts.net:18088/
MCP: POST https://alphaminds.tail20c2b.ts.net:18088/mcp
Heading: TriGate — PureVPN · Cloudflare DNS · ControlD. Light/dark
only, system default first load, persisted choice. Blank-body defect
fixed (JS syntax error in credential status line; login card visible by
default, dashboard after auth). Screenshots (stub data, empty/masked
credential fields): screenshots/trigate-{mobile,desktop}-{light,dark}.png

Same-token verdict: single PACKAGE_TOKEN authenticates UI sign-in
(200) and MCP bearer tools/list (38 tools); unauthenticated MCP 401.
Upstream provider tokens remain separate Coolify env vars.

## Region latency table (container, via MCP, external inbound)
Latency = ping 1.1.1.1 avg through tunnel. Inbound = external HTTP to
exit IP on 8443/8444/9443/18080, listener counts.

| Region | Protocol | Exit city | Latency avg ms | Inbound |
|---|---|---|---:|---|
| AE | UDP | Dubai | 37.8 | No (000 x4, counts 0) |
| IN | UDP | Mumbai | 113.6 (99.7 retest) | **Yes (200 x4, counts 1)** |
| SG | UDP | Singapore | 200.2 | Yes (200 x4) |
| HK | UDP | Hong Kong | 238.0 | No (000 x4) |
| TR | UDP | Istanbul | 235.9 | Yes (200 x4) |
| AE | TCP | — | connect failed 63s | — |
| IN | TCP | — | connect failed 63s | — |
| SG | TCP | — | connect failed 63s | — |
| HK | TCP | — | connect failed 63s | — |
| TR | TCP | — | connect failed 63s | — |
| IN | WireGuard | — | connect failed 63s | — |
| US | UDP | New York | 271.9 (earlier) | Yes (200 x4) |

Recommendation: **IN Mumbai UDP** — lowest latency with proven inbound.
TCP and WireGuard connects fail in container (CLI protocol list shows
TCP/UDP; WireGuard enum accepted but connect fails — named gap).
Stopped expanding after AE/IN/SG/HK/TR tested; IN is clear winner.

## Merged package
- PureVPN CLI container connected IN UDP (exit changed across
  redeploys: .130/.131/.132/.35 in Mumbai range).
- Cloudflare DDNS updater (ddns container, PureVPN namespace): exit
  detection, published record via DoH, mismatch alarm, 60s check,
  dry-run toggle ON, token absent. Status verified: exit matches
  published, mismatch false, api_result dry-run. **Honest source:
  custom tiny updater using the official Cloudflare API directly
  (api.cloudflare.com/client/v4), not Wrangler/Cloudflare CLI/package.
  Justification: lean, no Node dependency, ~one file, official API
  only; no approved-CLI claim.**
- ControlD (controld container, PureVPN namespace): ctrld v1.5.13
  linux_nocgo static binary, sha256 pinned, supervisor toggles
  resolver/heartbeat, heartbeat DNS query verify.controld.com answers
  ok, rollback hostname publishes current IN exit. Resolver ID copied
  server-side from old service env, never printed.
- Forwarders 8443/8444/9443/18080 in PureVPN namespace to native
  Traefik (target configurable TRAEFIK_FORWARD_TARGET env).
- External Qwen proof through package: from Gluetun tunnel exit to IN
  exit IP with Host ai.blackbyte.net: no key 401, correct key 200
  model list, wrong host 404. Internal Traefik 401. DNS name itself
  still CNAME to ControlD hostname (now publishing IN exit); record
  switch to Cloudflare A deferred until CF token entered.
- Gluetun NOT retired: gate is external proof through Cloudflare A
  record + package; token absent, so retirement deferred. Old service
  running healthy, rollback intact.

## Configuration (no hardcoded domain)
grep gateway_ddns.py: no blackbyte.net / controld.live literals.
Config via Coolify env + UI/MCP settings: CF_DDNS_ZONE,
CF_DDNS_RECORD_NAME, CF_DDNS_TTL, CF_DDNS_PROXIED,
CF_DDNS_CHECK_INTERVAL, EXIT_DETECTION_URL, CF_API_BASE, CF_DOH_URL,
TRAEFIK_HOST_RULE_DOMAIN, QWEN_PUBLIC_HOSTNAME,
CONTROLD_ROLLBACK_HOSTNAME, TRAEFIK_FORWARD_TARGET, toggles.
Defaults live in env only. Non-secret change proof: MCP
ddns_config_set TTL 60->120->60 ok.
Secrets Coolify env only, masked status in UI/MCP, no input fields,
no MCP secret-set tools: PACKAGE_TOKEN, CF_DDNS_API_TOKEN (empty
placeholder), CONTROLD_API_TOKEN (empty placeholder),
CONTROLD_RESOLVER_ID (set), PUREVPN_USER (set), PUREVPN_PASSWORD
(set). Changing env + redeploy/restart picks values up (proven by
CTRLD download URL/checksum env change + redeploy).

Token steps for Sohail: Cloudflare dashboard -> My Profile -> API
Tokens -> Create Token -> Edit zone DNS template -> zone = your zone
only -> create -> paste into Coolify env CF_DDNS_API_TOKEN on the
package service -> redeploy -> turn Dry-run toggle off in TriGate.
ControlD read token similarly into CONTROLD_API_TOKEN.

## MCP coverage (38 tools)
PureVPN: every CLI flag mapped (version/login/logout/connect/
recommended/disconnect/locations+PF filter/protocols/protocol set/
account/info/help) + status, login status, latency, inbound
test/status, logs, connect_by_name. Gaps: TCP/WireGuard connect fails
in container; no kill-switch CLI flag; CLI exposes no byte counters,
reconnect count, or uptime.
Cloudflare: ddns_status, ddns_force_update, ddns_config_get/set,
ddns_set_enabled, ddns_set_dry_run, cloudflare_record_read.
ControlD: controld_status, profiles, devices, account, subscription,
resolver_status, resolver_set, heartbeat_set, test_query. API tools
return token-not-set until CONTROLD_API_TOKEN entered.
Telemetry: telemetry_status, telemetry_history (ring buffer 120).
Credential: credential_status (masked only).

## Telemetry source map
- VPN state/exit/protocol: PureVPN CLI info/status (native).
- Latency: ping through tunnel (CLI exposes no latency command).
- Inbound: package listener counts; forwarder/Traefik proof external.
- Cloudflare record/match/API result: official Cloudflare API +
  Cloudflare DoH published-record check (propagation).
- ControlD resolver/heartbeat: ctrld process + DNS query latency/
  answers; published hostname via DoH; profiles/devices via ControlD
  official API when token present.
- Gaps: CLI byte counters, reconnect count, uptime — not exposed.

## Regression / cost
Coolify 302, Qwen health ok, PentAGI 200, TechXchange external 200,
Gluetun healthy, cloudflared up. Package memory about 147 MiB total
idle (purevpn 36, controld 56, gateway 17, ddns 17, mcp-ui 16,
forwarders 4x1), CPU near zero idle.

## Cutover remaining (Sohail)
1. Enter CF_DDNS_API_TOKEN (scoped Edit zone DNS, one zone) in
   Coolify env, redeploy, dry-run toggle off. Updater switches record
   CNAME->A TTL60 proxied false, only while VPN connected.
2. Verify ai hostname external 401/200 through Cloudflare A record.
3. Then retire Gluetun: stop old service via Coolify API, keep
   definition stopped for rollback, do not delete.
4. Optional CONTROLD_API_TOKEN read token for profiles/devices.
Rollback: repoint record CNAME to ControlD hostname, restart old
Gluetun service, disconnect package VPN.

## TriGate theme toggle — Chilly styling (2026-12-20 ~17:45 Dubai)
Source: Chilly Premium theme tokens in workspace chilly-factory
issue244-src wp-content/themes/chilly-premium/assets/css/main.css
(V2 Premium design tokens). Applied to TriGate gateway UI:
Chilly red #E30613 primary, navy ink #0B1526 / dark bg #071426,
surface #FFFFFF / #0D213E, muted #52637A / #B3C2D6, border
#E8EDF4 / #1C3557, Inter body + Montserrat display font stacks,
radius 22px cards / 999px pill buttons, soft Chilly shadows.
Fonts are named stacks with system fallback; no external font
fetch added to the private page.
Toggle: prominent header round pill (68x36) with sliding circle
knob, sun in light, moon in dark, one click, role=switch,
aria-label "Dark theme", light/dark only, system default first
load, persisted localStorage trigate-theme, pre-paint head script
(html[data-theme], Chilly pattern). Visible on login and dashboard.
Deployed via Coolify PATCH compose (3 gateway payloads replaced,
env untouched) + deploy; containers recreated, brief Created
window ~17:42-17:44 Dubai, then all 9 package containers up.
Playwright (exact deployed HTML, dashboard shell stub-visible,
API panels show Loading in file context): mobile 390 + desktop
1280, light bg rgb(251,252,254) -> click -> dark
rgb(7,20,38), checked/stored dark, reload persists dark,
no horizontal overflow, no page errors.
Screenshots: screenshots/trigate-theme-{mobile,desktop}-{light,dark}.png
Regression: live page 200 contains themeToggle + Chilly red,
health ok gateway, MCP auth 200 with 38 tools, MCP unauth 401,
wrong-token login 401, Qwen 200, TechXchange 200, Coolify
service running:unknown. No secrets printed.

## TriGate deduplication + collapsible cards (2026-12-20 ~17:52 Dubai)
Sohail screenshot critique: Monitoring duplicated card details, raw JSON
clutter, purpose unclear. Redesign deployed via Coolify PATCH compose
(3 gateway payloads replaced, env untouched) + deploy; 9 package
containers recreated, gateway health ok, live page contains new
markers, no telemetry JSON block.
- Monitoring: compact summary strip only — 3 status dots, latency,
  public exit, last check, inbound listener status, auto-refresh
  toggle/interval, latency sparkline, native status-history dot chart
  (VPN connected / DNS match / resolver heartbeat from ring buffer).
  Charts project native samples only; no invented counters.
- PureVPN / Cloudflare DDNS / ControlD: collapsible details cards,
  status dot + one-line summary in header, expanded state persisted
  (localStorage trigate-cards), default PureVPN expanded, other two
  collapsed. Human-readable fields inside; raw JSON only in Output
  collapsible after an action. Credentials/Configuration collapsed.
- Inconsistencies fixed: region/protocol selectors sync to connected
  Mumbai IN UDP (was defaulting to United States), port-forwarding
  filter defaults on, public exit (detected, DNS-published) labelled
  separately from CLI-reported connection endpoint with explanation.
- Screenshots (authenticated stub, masked fields):
  screenshots/dedup/trigate-{mobile,desktop}-{light,dark}-{collapsed,expanded}.png
- Regression: MCP unauthenticated 401, Qwen health ok, TechXchange
  200, PureVPN CLI connected Mumbai IN UDP after redeploy.
