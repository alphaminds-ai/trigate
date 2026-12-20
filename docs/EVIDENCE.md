# TriGate repackage + Stitch redesign evidence — 2026-12-20 night Dubai

## Repackage verified on alphaminds
- 9 package containers up (purevpn-cli, mcp-ui, gateway, ddns, controld, forwarder1-4), Coolify-managed.
- purevpn-cli mounts: /lib/modules:/lib/modules read-only present, purevpn_opt, purevpn_state.
- Dependencies present in container: openvpn, wg, nft, modprobe, killall, dig, resolvconf shim /usr/local/sbin/resolvconf, journalctl shim /usr/local/bin/journalctl. Entrypoint installs nftables kmod psmisc dnsutils wireguard-tools etc.
- Agent: stale cleanup + retry once, [ERROR]=failure, PROTOCOLS TCP/UDP/WireGuard.
- UDP/TCP working (matrix evidence), WireGuard visible honest Down, ticket 2344420 update sent, support confirmed PF UDP/TCP/WireGuard max 15 ports.
- India UDP restore + external Qwen: attempted after redeploy settled; result appended below / final report. Qwen was 000 while VPN disconnected during redeploy; TechXchange 200.

## Frontend diagnosis
See frontend-diagnosis.md — 10 issues root-caused.

## User story
See user-story-100-percent-coverage.md — every CLI flag mapped UI+MCP+evidence gate, Cloudflare/ControlD, monitoring, contract clauses.

## Stitch design (Sohail review before implementation)
- Project: TriGate - PureVPN Cloudflare ControlD, projects/4498858837317332738, private.
- Screens: TriGate Dashboard (Mobile 390px), TriGate Dashboard (Desktop Light). Design system TriGate Chilly.
- Screenshots: stitch-trigate-mobile.png, stitch-trigate-desktop.png.
- Matches: monitoring graphic strip top, 3 collapsible cards, toggles, PF filter on, protocol pills WireGuard Down badge, round sun/moon toggle, Chilly red/navy, credentials/config collapsed set-only.
- Sample-data warnings for implementation: Zurich/exit/latency/expiry/version are Stitch placeholders, replace native; mobile Uptime 99.8% is invented telemetry, remove (status-history dots only); dark variant not generated yet, generate/verify in implementation Playwright light+dark.
- Next: Sohail approves design -> map UI to all CLI/MCP per user story -> Playwright E2E mobile/desktop light/dark -> India UDP final + external proof.

## Restore attempt outcome 22:53 Dubai
India UDP connect: 2 attempts timeout at Checking authentication, info disconnected, external ports 8443/8444/9443/18080 all 000. Turkey attempt: gateway connection closed mid-connect. Cause observed: package redeploying repeatedly by parallel lane (containers Created/Up minutes, purevpn-cli removed mid-connect). Account status ok paid active expiry 2028, version 2.0.1. Restore gate NOT met tonight in this lane; retry India UDP once redeploys stop, then external proof. Do not claim Qwen external working until 401s return.
