# TriGate daemon state investigation — 2026-12-21 morning Dubai

## Root cause (proven, not upstream, not account throttling)
PID 1 in the purevpn-cli container was `python3 /app.py`, which never reaps
orphaned children. After the first disconnect on 2026-12-20 night, an
`[openvpn]` zombie (plus ~40 `[killall]` zombies) stayed parented to PID 1.
The daemon's connect command is:

    killall -w openvpn ; /usr/sbin/openvpn --config /tmp/<ts>.ovpn ...

`killall -w` waits until every openvpn process dies. A zombie never dies
while its parent will not wait(), so every later connect hung inside
killall, OpenVPN never started, and the CLI sat at "Checking
authentication..." until the 80s timeout. Observed live 2026-12-21
07:23 Dubai: `killall -w openvpn` running, no openvpn process, CLI hanging.
That explains: first connect after fresh container works; every connect
after a disconnect fails in all regions/protocols; cooldown retry
2026-12-21 03:31 Dubai failed identically; daemon restart did not fix it
(and made it worse by orphaning the daemon's children to PID 1).

## Evidence collected before fix
- Daemon pured 1.4.1 up, IPC 127.0.0.1:9485 listening, CLI 2.0.1.
- Account check (`-a`) authenticates quickly: paid, active, expires
  28 Feb 2028. Auth host atomapi.com resolves, HTTPS 200. Routes/DNS/
  iptables/nft clean, no tun0/wg0 while disconnected, exit IP normal.
- Persisted state `/root/.config/purevpn-cli` (volume): 8 type/value JSON
  files, values not read/printed. No state-file writes during failed
  cooldown attempt, but daemon did write fresh /tmp/*.ovpn configs per
  attempt (39 pairs), proving connect reached the daemon and died at the
  killall step before OpenVPN spawn.
- Deployed app.py differed from repo (daemon-restart code only deployed);
  synced repo to deployed truth before editing.

## Fix deployed via Coolify (service wxxsb9fra1fmzfe3dr1r5bg7)
1. Compose: `init: true` on purevpn-cli — tini (`/sbin/docker-init`) as
   PID 1 reaps orphaned zombies. Compose rebuilt from deployed structure
   with secret env values replaced by `${VAR}` placeholders (API read
   redacts values; patching redacted compose back would have destroyed
   tokens). All placeholder keys verified present in Coolify envs.
2. Removed `restart_daemon()` from app.py (it orphaned children and left
   a pured zombie under the Python agent; unnecessary once tini reaps).
   Root-cause comment left in `ensure_disconnected()`.
3. Regression tests added: compose contains `init: true`; app has no
   `restart_daemon`. Local suite 22/22 pass.

## Verification after fix (2026-12-21 ~07:29-07:40 Dubai)
- PID 1 = docker-init, zombies = 0, daemon up, account OK.
- India UDP connect attempt 1, ~12s, Mumbai exit 172.94.104.130.
  External Qwen proof: ai.blackbyte.net ports 8443/8444/9443/18080 all
  returned 401 (API-key rejection) — inbound forwarding delivered.
  TechXchange 200.
- Sequential regression: disconnect (12.8s) then reconnect India UDP
  attempt 1 (8.4s), external 8443/18080 401. This exact flow failed
  every time before the fix.
- After second redeploy (daemon-restart removal): connect India UDP
  17.7s, disconnect 9.8s, reconnect 8.5s, zombies = 0. Left connected
  Mumbai UDP (exit 172.94.104.35 at last check).
- UI API status via gateway: connected Mumbai IN UDP, account masked,
  version 2.0.1. Playwright MCP dashboard load attempted; tailnet name
  reset through the VM proxy relay, so no screenshot proof this run —
  UI state verified through the gateway API instead.

## Separate residual (not the daemon hang)
After the second redeploy, external ai.blackbyte.net ports timed out
while India UDP stayed connected and DNS correctly published the current
exit. Internal checks: forwarders listening, direct Qwen container
10.0.1.14:8080 returns 401 instantly, WordPress route via Traefik 200,
but Traefik route Host(ai.blackbyte.net) on https8443 hangs (also from
host). External proof passed at 07:29 Dubai before that redeploy, so
inbound delivery itself works; the Traefik qwen-ai route/backend
selection is the suspect leg and needs its own check (no proxy restart
done — Coolify core). Do not claim external Qwen currently passing
until re-verified; India UDP connection itself is restored and stable.

## Ticket implication
No PureVPN ticket addendum needed for the sequential-connect hang: it
was our container PID 1, not PureVPN. WireGuard region-endpoint and
Netherlands/AE inbound findings remain valid upstream items.
