# TriGate user story — 100% PureVPN CLI coverage + Cloudflare DNS + ControlD

Date: 2026-12-20. Owner: Sohail. Status: requirement for Stitch design review; implementation mapping only after Sohail approves design.

## Story
As Sohail, I open one private page (TriGate) on phone or desktop and control PureVPN, Cloudflare DNS and ControlD with toggles and collapsible cards, so I never need a terminal, raw JSON, or three separate portals. Every PureVPN CLI capability is reachable from the page and from MCP with the same single package token. Nothing is invented: every number shown comes from a native CLI/API/sample.

## PureVPN CLI coverage map (every --help flag)
| CLI flag | Meaning | UI control | MCP tool | Evidence gate |
|---|---|---|---|---|
| -i / --login | device-code login | Login button + activation link + code, status poll | purevpn_login_start/status | complete FusionAuth URL, code expiry shown |
| -o / --logout | logout | Logout button (confirm) | purevpn_logout | account shows logged out |
| -c ISO / --connect | connect region | Region selector + Connect toggle | purevpn_connect | info shows region/protocol/exit |
| -c "Name" | connect by name | searchable region list | purevpn_connect_by_name | resolves ISO then connects |
| -r / --recommended | recommended server | Recommended button | purevpn_recommended | info connected |
| -d / --disconnect | disconnect | Connect toggle off | purevpn_disconnect | info disconnected + stale cleanup true |
| -l / --location | list 68 locations, PF tags | Region selector, PF-only toggle (default on) | purevpn_locations | 68 rows, 18 PF |
| -s / --protocol (list) | supported protocols | Protocol selector TCP/UDP/WireGuard | purevpn_protocols | list matches CLI |
| -p X / --protocol X | set protocol | Protocol selector | purevpn_protocol_set | set ok; [ERROR] output = failure even exit 0 |
| -a / --account | account, expiry | Account fields (masked email/user) | purevpn_account | paid/active/expiry, scrubbed |
| -n / --info | connection info | Status fields: region, city, protocol, exit, kill switch | purevpn_info/status | syncs selectors to connected state |
| -v / --version | CLI version | Version field | purevpn_version | 2.0.1 |
| -h / --help | help text | Help collapsible | purevpn_help | text rendered, no raw dump default |
Extra (native-derived, labelled): latency ping sample, inbound listener test 4 PF ports, logs tail scrubbed, diagnostics scrubbed.

## Protocol honesty contract
- UDP: working, PF inbound proven 12/18 regions.
- TCP: working, 15/18 PF connect, India inbound all 4 ports.
- WireGuard: visible/selectable, status badge "Down — handshake no data (ticket 2344420)" until received bytes + Google ping through tunnel prove otherwise. Never show connected on interface-up alone.
- Support confirmed PF over UDP, TCP and WireGuard, max 15 ports.

## Cloudflare DNS story
As Sohail I see exit IP, published record, match/mismatch, last update, API result; toggles: updater on/off, dry-run on/off; Force update button; config fields (zone/record/TTL/proxied/interval) editable non-secret; token only in Coolify env, UI shows set/not-set. MCP: ddns_status, ddns_force, ddns_config_get/set, ddns_toggle, cloudflare_record_read. Gate: record follows region change, external Qwen 401/200.

## ControlD story
Resolver + heartbeat toggles, hostname published exit, profiles/devices/account/subscription read cards, test query button. Token/resolver only Coolify env, masked set/not-set. MCP: controld_status/profiles/devices/account/subscription/resolver_status/resolver_set/heartbeat_set/test_query. Gate: hostname publishes current exit.

## Monitoring story (top, graphic, no duplication)
One compact strip: 3 status dots, latency sparkline (native samples), status-history dot chart (VPN/DNS-match/heartbeat ring buffer), public exit, last check, inbound status, auto-refresh toggle + interval. No raw JSON. Note on page: no invented counters (CLI exposes no bytes/reconnect/uptime).

## Contract clauses (machine evidence)
1. Selector sync: WHEN connected, region+protocol selectors SHALL equal info output.
2. Stale cleanup: WHEN connect/disconnect, agent SHALL kill stale openvpn/wg0, restore DNS, retry once; cleanup flags in response.
3. Error truth: WHEN CLI prints [ERROR], result SHALL be failure regardless exit code.
4. Busy state: WHEN action running, controls disabled with wait message; no double-submit.
5. Human fields: cards SHALL show labelled fields; raw output only collapsed Output after action.
6. Collapsibles: 3 service cards + credentials/config/output collapsed default except PureVPN; state persisted.
7. Theme: light/dark only, system default, round pill sun/moon toggle, persisted, Chilly colours (#E30613, navy ink, dark #071426/#0D213E), Inter/Montserrat.
8. Secrets: no credential inputs in UI; env-only; masked set/not-set; scrub email/user/keys/resolver in all output.
9. Restore gate: final state India UDP connected, external Qwen 401 all 4 ports, TechXchange 200.
10. Playwright gate: mobile 390 + desktop 1280, light+dark, sign-in, theme, collapsibles, every toggle/button, country+protocol switch, config save, console/network clean, screenshots.
