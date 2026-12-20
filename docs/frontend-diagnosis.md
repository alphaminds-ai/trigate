# TriGate frontend issue diagnosis — 2026-12-20

## What Sohail saw -> root cause -> fix state
1. Blank dark page, title+Theme only -> JS syntax error in deployed gateway page + redeploy churn. Fixed, rendered proof mobile/desktop.
2. Monitoring duplicated details below + raw JSON -> monitoring rendered telemetry object verbatim, same fields as cards. Fixed: compact graphic strip, sparkline + status-history from native ring buffer, raw removed.
3. Connected Mumbai but selector United States -> selectors defaulted, never synced from info. Fixed sync to connected state; contract clause 1.
4. Exit IP mismatch between cards -> public exit (internet-seen, DNS-published) vs CLI-reported endpoint on shared exits, unexplained. Fixed labels + in-place explanation.
5. PF filter off by default -> default false. Fixed default on.
6. WireGuard switch then connect fails, Turkey UDP then fails -> two stacked causes: (a) WireGuard hidden by missing /lib/modules + packages, CLI -p WireGuard printed [ERROR] but exit 0 so UI reported ok; (b) disconnect left stale openvpn process + Mumbai routes, next connect hung ~63s. Fixed: deps bundled, [ERROR]=failure, stale cleanup + retry, busy state.
7. Protocol list TCP/UDP only -> daemon hides WireGuard when modprobe fails. Fixed modules mount + nftables/kmod/psmisc/dnsutils + resolvconf/journalctl shims; WireGuard now listed, handshake still no data = upstream/down, ticket sent.
8. Raw dumps in cards -> fields rendered as JSON. Fixed human-readable fields, raw only collapsed Output.
9. Long cluttered page -> all cards expanded. Fixed collapsibles, credentials/config collapsed, state persisted.
10. Theme toggle invisible -> small text button. Fixed round pill 68x36 sliding sun/moon, Chilly theme.

## Remaining frontend risk
- Playwright functional country/protocol switching not yet passed (script ready, blocked by matrix/SSH earlier). Must pass before Done.
- WireGuard badge must stay honest Down until handshake+ping proof.
- Fresh Stitch design requested by Sohail; mapping after his approval, no implementation before review.
