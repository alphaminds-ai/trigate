# TriGate

PureVPN CLI + Cloudflare DNS + ControlD in one private package: consolidated
one-page UI (toggles, collapsible cards, monitoring graphic strip, Chilly
light/dark theme), MCP endpoint, and a CLI-to-API agent. Deployed through
Coolify on alphaminds, tailnet-only. Frontend sign-in removal directed
2026-12-20 (tailnet is the boundary); MCP keeps bearer-token protection.
Upstream secrets live only in Coolify environment variables, never in this
repository.

## Architecture (CLI -> API -> UI/MCP)

```
Browser UI --HTTP--> gateway_ddns.py (UI + DDNS + ControlD + MCP proxy)
MCP client --HTTP--> gateway_ddns.py /mcp (bearer PACKAGE_TOKEN)
gateway --allowlisted actions--> app.py agent (inside VPN container)
agent --> official purevpn-cli --> pured daemon (127.0.0.1:9485)
VPN container namespace: ctrld heartbeat, 4 Traefik forwarders (PF ports)
```

- `src/app.py` — agent mode (allowlisted CLI actions, stale-session cleanup,
  WireGuard handshake/counter judging) and UI/MCP mode. Stdlib only.
- `src/gateway_ddns.py` — gateway, Cloudflare DDNS updater (dry-run default),
  ControlD status/API, monitoring ring buffer.
- `src/entrypoint-package.sh` — hash-pinned PureVPN client install,
  dependencies (nftables, kmod, psmisc, dnsutils, wireguard-tools),
  resolvconf/journalctl shims, /lib/modules mount required for WireGuard.
- `docker-compose.yaml` — Coolify service definition (9 containers).

## PureVPN CLI 100% coverage matrix

| CLI flag | UI control | MCP tool |
|---|---|---|
| -i/--login | Login + activation link/code | purevpn_login_start/status |
| -o/--logout | Logout (confirm) | purevpn_logout |
| -c ISO/--connect | Region selector + Connect toggle | purevpn_connect |
| -c "Name" | Searchable region list | purevpn_connect_by_name |
| -r/--recommended | Recommended button | purevpn_recommended |
| -d/--disconnect | Connect toggle off | purevpn_disconnect |
| -l/--location | Region selector, PF-only toggle | purevpn_locations |
| -s/--protocol list | Protocol selector | purevpn_protocols |
| -p X set protocol | Protocol selector | purevpn_protocol_set |
| -a/--account | Account fields (masked) | purevpn_account |
| -n/--info | Status fields, selector sync | purevpn_info/status |
| -v/--version | Version field | purevpn_version |
| -h/--help | Help collapsible | purevpn_help |
| derived | Latency, inbound test, logs, port selection | purevpn_latency/inbound/logs |

Full user story and contract clauses: `docs/user-story-100-percent-coverage.md`.
Frontend diagnosis: `docs/frontend-diagnosis.md`. Design: `design/`.

## Protocol honesty

UDP and TCP working with port-forwarding inbound proven in multiple regions.
WireGuard is region-dependent: handshake + Google ping proven United States,
United Arab Emirates, Netherlands; handshake fails India, Germany, United
Kingdom, Singapore, Turkey, Japan, Egypt (PureVPN ticket 2344420). UI judges
WireGuard by handshake/counters, never interface-up or CLI return alone.

## Build

CI (`.github/workflows/ci.yml`): syntax compile, secret scan, compose YAML
validation, unit/mock tests (`tests/run.py`). No deployment from CI; Coolify
deploy is manual after review.
