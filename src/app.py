#!/usr/bin/env python3
"""PureVPN CLI package: agent mode (inside VPN container, allowlisted CLI)
and ui mode (one-page web UI + MCP JSON-RPC over HTTP). Stdlib only."""
import glob, json, os, re, subprocess, threading, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
import hashlib, hmac, socket

MODE = os.environ.get("MODE", "ui")
TOKEN = os.environ.get("PACKAGE_TOKEN", "")
AGENT_URL = os.environ.get("AGENT_URL", "http://purevpn-cli:18089").rstrip("/")
CLI = os.environ.get("PUREVPN_CLI", "/opt/purevpn-cli/bin/purevpn-cli")
CLIENT_ID = "fb7b03a9-364d-4607-a162-8e86afe5256c"
TENANT_ID = "9707f41e-21a4-bbc5-dcbc-fdf6b61cc68f"
PROTOCOLS = ["TCP", "UDP", "WireGuard"]  # CLI lists all three once /lib/modules + nft/kmod present
PF_PORTS = [8443, 8444, 9443, 18080]
ISO_RE = re.compile(r"^[A-Z]{2}$")
_LOG=[]; _LOG_LOCK=threading.Lock()
def log_event(msg):
    line=time.strftime("%Y-%m-%dT%H:%M:%S%z")+" "+scrub(msg)[:500]
    with _LOG_LOCK:
        _LOG.append(line); del _LOG[:-200]
    print(line,flush=True)

def scrub(t):
    if not isinstance(t, str): t = str(t)
    t = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[masked-email]", t)
    t = re.sub(r"purevpn0s[0-9]+", "[masked-vpn-user]", t)
    t = re.sub(r"(?i)(password|token|secret|authorization|resolver_id|api[_-]?key|privatekey|presharedkey|publickey)\s*[:=]\s*\S+", r"\1=[redacted]", t)
    return t[:20000]

def run_cli(args, timeout=60):
    try:
        p = subprocess.run([CLI] + args, capture_output=True, text=True, timeout=timeout)
        out = scrub((p.stdout or "") + (p.stderr or ""))
        # CLI prints [ERROR] but exits 0 (e.g. bad protocol); treat as failure
        failed = p.returncode != 0 or "[ERROR]" in out
        return {"ok": not failed, "exit": p.returncode, "output": out,
                **({"error": "PureVPN client reported an error"} if failed else {})}
    except subprocess.TimeoutExpired as e:
        return {"ok": False, "exit": None, "output": scrub((e.stdout or b"").decode(errors="ignore") if isinstance(e.stdout, bytes) else (e.stdout or "")), "error": "timeout"}
    except Exception as e:
        return {"ok": False, "exit": None, "output": "", "error": scrub(e)}

def parse_locations(text):
    rows = []
    for line in text.splitlines():
        m = re.match(r"│\s*\d+\s*│\s*'([^']+)'\s*│\s*'([A-Z]{2})'\s*│\s*'([^']*)'\s*│\s*'([^']*)'\s*│", line)
        if m:
            name, iso, protos, tags = m.groups()
            rows.append({"name": name, "iso": iso,
                         "protocols": [p.strip() for p in protos.split(",")],
                         "tags": [t.strip() for t in tags.split(",") if t.strip() and t.strip() != "-"],
                         "pf": "PF" in tags})
    return rows

_inbound = {"running": False, "counts": {}, "exit_ip": None, "started": None}
def inbound_start():
    # Forwarders (socat) already listen on PF ports in this namespace and
    # relay to Traefik; binding again fails Address-in-use. Report native
    # listening state; external delivery proven by hitting exit:port.
    try:
        ss=subprocess.run(["ss","-tln"],capture_output=True,text=True,timeout=10).stdout
    except Exception: ss=""
    listening={str(p):(f":{p} " in ss or f":{p}\n" in ss) for p in PF_PORTS}
    if all(listening.values()):
        _inbound.update(running=True,counts={str(p):"forwarder listening" for p in PF_PORTS},started=time.time())
        try: _inbound["exit_ip"]=urllib.request.urlopen("https://api.ipify.org",timeout=8).read().decode().strip()
        except Exception: _inbound["exit_ip"]=None
        return dict(_inbound)
    if _inbound["running"]: return dict(_inbound)
    _inbound.update(running=True, counts={str(p): 0 for p in PF_PORTS}, started=time.time())
    try:
        _inbound["exit_ip"] = urllib.request.urlopen("https://api.ipify.org", timeout=8).read().decode().strip()
    except Exception:
        _inbound["exit_ip"] = None
    def serve(port):
        try:
            s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", port)); s.listen(5); s.settimeout(30)
            end = time.time() + 30
            while time.time() < end:
                try:
                    c, _ = s.accept(); _inbound["counts"][str(port)] += 1
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); c.close()
                except socket.timeout: break
            s.close()
        except Exception as e:
            _inbound["counts"][str(port)] = f"error:{scrub(e)}"
    for p in PF_PORTS: threading.Thread(target=serve, args=(p,), daemon=True).start()
    threading.Timer(31, lambda: _inbound.update(running=False)).start()
    return dict(_inbound)

def _openvpn_pids():
    try:
        out = subprocess.run(["pgrep", "-x", "openvpn"], capture_output=True, text=True, timeout=10).stdout
        pids = []
        for x in out.split():
            if not x.strip().isdigit(): continue
            try:
                state = open(f"/proc/{x}/stat").read().rsplit(") ", 1)[1].split()[0]
            except Exception:
                continue
            if state != "Z": pids.append(int(x))  # zombies are already dead
        return pids
    except Exception:
        return []

def _tun_present():
    return os.path.exists("/sys/class/net/tun0")

def cleanup_stale():
    """Disconnect sometimes leaves openvpn + tun0 routes while CLI says
    disconnected; that stale session makes every later connect hang ~63s.
    Kill leftover openvpn and wait for tun0 to disappear."""
    pids = _openvpn_pids()
    # Stale WireGuard: failed WG connect leaves wg0 + policy routes + WG DNS,
    # which breaks every later connect/DNS. Remove interface, restore DNS.
    wg_stale = False
    try:
        r = subprocess.run(["ip","link","show","wg0"],capture_output=True,text=True,timeout=10)
        if r.returncode == 0:
            wg_stale = True
            subprocess.run(["wg-quick","down","/tmp/wg0.conf"],capture_output=True,text=True,timeout=20)
            subprocess.run(["ip","link","del","wg0"],capture_output=True,text=True,timeout=10)
            subprocess.run(["/usr/local/sbin/resolvconf","-d","wg0"],capture_output=True,text=True,timeout=10)
    except Exception:
        pass
    if not pids and not _tun_present():
        return {"stale_cleaned": wg_stale, "wg_cleaned": wg_stale}
    for pid in pids:
        try: os.kill(pid, 15)
        except Exception: pass
    for _ in range(10):
        time.sleep(1)
        if not _openvpn_pids() and not _tun_present(): break
    for pid in _openvpn_pids():
        try: os.kill(pid, 9)
        except Exception: pass
    for _ in range(5):
        time.sleep(1)
        if not _tun_present(): break
    return {"stale_cleaned": True, "wg_cleaned": wg_stale, "pids": pids, "tun_gone": not _tun_present()}

def wg_state():
    """Judge WireGuard by handshake + counters, never CLI return alone:
    CLI can hang at Checking authentication while tunnel works (US/UAE/NL),
    and interface-up with 0 received is down (IN/DE/GB/SG/TR/JP/EG)."""
    try:
        r=subprocess.run(["wg","show","wg0","latest-handshakes"],capture_output=True,text=True,timeout=10)
        if r.returncode!=0: return {"interface":False,"handshake_age_s":None,"rx_bytes":0,"tx_bytes":0,"working":False}
        hs=r.stdout.split()
        tr=subprocess.run(["wg","show","wg0","transfer"],capture_output=True,text=True,timeout=10).stdout.split()
        ts=int(hs[1]) if len(hs)>1 and hs[1].isdigit() else 0
        rx=int(tr[1]) if len(tr)>2 and tr[1].isdigit() else 0
        tx=int(tr[2]) if len(tr)>2 and tr[2].isdigit() else 0
        age=int(time.time())-ts if ts else None
        return {"interface":True,"handshake_age_s":age,"rx_bytes":rx,"tx_bytes":tx,
                "working":bool(ts and age is not None and age<180 and rx>0)}
    except Exception:
        return {"interface":False,"handshake_age_s":None,"rx_bytes":0,"tx_bytes":0,"working":False}

def connect_wireguard(iso, timeout=95):
    """Run CLI connect, poll wg handshake; success = recent handshake + rx>0
    even if CLI hangs. Kill CLI once judged either way."""
    proc=subprocess.Popen([CLI,"-c",iso],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    deadline=time.time()+timeout; judged=None
    while time.time()<deadline:
        time.sleep(5); st=wg_state()
        if st["working"]: judged=st; break
        if proc.poll() is not None:
            time.sleep(3); st=wg_state()
            if st["working"]: judged=st
            break
    if proc.poll() is None:
        proc.kill()
    try: out=proc.communicate(timeout=10)[0] or ""
    except Exception: out=""
    st=judged or wg_state()
    return {"ok":bool(st["working"]),"exit":proc.returncode,"output":scrub(out),
            "wireguard":st,
            **({} if st["working"] else {"error":
              f"WireGuard handshake received no data in {iso} (rx={st['rx_bytes']}B). "
              "Region-dependent upstream provisioning: works US/UAE/Netherlands, "
              "fails IN/DE/GB/SG/TR/JP/EG (ticket 2344420). Use UDP or TCP here."})}

def _connected(info_output):
    t = (info_output or "").lower()
    return "connected" in t and "not connected" not in t and "connect your vpn" not in t

def ensure_disconnected():
    # Root cause of the 2026-12-20 sequential-connect hang was NOT daemon
    # session state: PID 1 was python3 /app.py, which never reaps orphaned
    # children. After the first disconnect an [openvpn] zombie stayed
    # parented to PID 1, and the daemon connect command starts with
    # `killall -w openvpn`, which waits forever for that zombie to die, so
    # OpenVPN never started and the CLI hung at "Checking authentication".
    # Fix is compose `init: true` (tini as PID 1 reaps orphans). Restarting
    # the daemon made it worse (orphaned its children); do not re-add it.
    info = run_cli(["-n"], 30)
    steps = []
    if _connected(info["output"]):
        steps.append(run_cli(["-d"], 90))
        time.sleep(2)
    clean = cleanup_stale()
    return steps, clean

def diagnostics():
    cmds = [
        ["sh","-c","ps aux | grep -v grep"],
        ["sh","-c","wg show all 2>&1; ip -br link; ip rule; ip route"],
        ["sh","-c","ls -la /tmp/; grep -E '^(Address|DNS|AllowedIPs|Endpoint|PersistentKeepalive)' /tmp/wg0.conf 2>&1"],
        ["sh","-c","iptables -L -n -v 2>&1 | head -n 40; iptables -t mangle -L -n 2>&1 | head -n 20"],
        ["sh","-c","cat /etc/resolv.conf; ls -la /usr/sbin/resolvconf; head -n 5 /opt/purevpn-cli/atom-update-resolve-conf-wg"],
        ["sh","-c","ss -tulpn 2>&1 | head -n 30"],
        ["python3","-c","import re; [print(f, sorted(set(x.decode() for x in re.findall(rb'[ -~]{8,}', open(f,'rb').read()) if re.search(rb'atomapi|journalctl|wg-quick|resolvconf|modprobe|nftables|wireguard', x, re.I)))[:40]) for f in ['/opt/purevpn-cli/bin/purevpn-cli','/opt/purevpn-cli/pured-linux-x64']]"],
        ["sh","-c","getent ahosts atomapi.com; curl -s -m 8 -o /dev/null -w 'atomapi:%{http_code} %{remote_ip}\\n' https://atomapi.com/; ip -6 addr; ls /sys/kernel/debug/ 2>&1 | head -3; ls -la /sys/kernel/debug/dynamic_debug/control 2>&1"],
        ["sh","-c","ping -c2 -W2 45.74.36.2 2>&1; ping -c2 -W2 1.1.1.1 2>&1; getent hosts atomapi.com; echo getent:$?; curl -s -m 8 -o /dev/null -w 'ipify:%{http_code} %{time_total}\\n' https://api.ipify.org; curl -s -m 8 https://api.ipify.org; echo"],
    ]
    out = []
    for c in cmds:
        try:
            r = subprocess.run(c, capture_output=True, text=True, timeout=30)
            out.append("$ " + " ".join(c) + "\n" + scrub((r.stdout or "") + (r.stderr or "")))
        except Exception as e:
            out.append("$ " + " ".join(c) + "\nERROR " + scrub(e))
    return {"ok": True, "output": "\n".join(out)[:19000]}

def parse_openvpn_profile(text, name=""):
    """Scrubbed endpoint/profile facts only; never cert/key/auth material."""
    out={"file":os.path.basename(name) if name else None,"protocol":None,"remote_host":None,"remote_port":None,"cipher":None,"auth_user_pass":False,"remote_cert_tls":None}
    for line in (text or "").splitlines():
        parts=line.strip().split()
        if not parts: continue
        if parts[0]=="proto" and len(parts)>1: out["protocol"]=parts[1]
        elif parts[0]=="remote" and len(parts)>2: out["remote_host"],out["remote_port"]=parts[1],parts[2]
        elif parts[0] in ("cipher","data-ciphers") and len(parts)>1: out["cipher"]=parts[1]
        elif parts[0]=="auth-user-pass": out["auth_user_pass"]=True
        elif parts[0]=="remote-cert-tls" and len(parts)>1: out["remote_cert_tls"]=parts[1]
    return out

def parse_wireguard_profile(text, name=""):
    """Endpoint/allowed/DNS only; keys deliberately never returned."""
    out={"file":os.path.basename(name) if name else None,"endpoint":None,"allowed_ips":None,"dns":None,"persistent_keepalive":None,"address_present":False}
    for line in (text or "").splitlines():
        if "=" not in line: continue
        k,v=[x.strip() for x in line.split("=",1)]
        lk=k.lower()
        if lk=="endpoint": out["endpoint"]=v
        elif lk=="allowedips": out["allowed_ips"]=v
        elif lk=="dns": out["dns"]=v
        elif lk=="persistentkeepalive": out["persistent_keepalive"]=v
        elif lk=="address": out["address_present"]=bool(v)
    return out

def endpoints_profiles():
    ovpn=[]
    for path in sorted(glob.glob("/tmp/*.ovpn"))[-10:]:
        try: ovpn.append(parse_openvpn_profile(open(path,errors="ignore").read(),path))
        except Exception: pass
    wg=[]
    for path in sorted(glob.glob("/tmp/wg*.conf"))[-5:]:
        try: wg.append(parse_wireguard_profile(open(path,errors="ignore").read(),path))
        except Exception: pass
    wg_live=None
    try:
        r=subprocess.run(["wg","show","wg0","endpoints"],capture_output=True,text=True,timeout=10)
        if r.returncode==0 and r.stdout.strip():
            # peer public key is first field: drop it, keep endpoint only
            wg_live=r.stdout.strip().split()[-1]
    except Exception: pass
    info=run_cli(["-n"],30)
    fields={}
    for line in info.get("output","").splitlines():
        if ":" in line:
            k,v=line.split(":",1); fields[k.strip()]=v.strip()
    return {"ok":True,"openvpn_profiles":ovpn,"wireguard_profiles":wg,
      "wireguard_live_endpoint":wg_live,"wireguard":wg_state(),
      "connection":{"location":fields.get("Connection location"),"protocol":fields.get("Protocol"),
        "endpoint_or_exit":fields.get("Connection IP address"),
        "kill_switch":fields.get("Internet Kill Switch"),"kill_switch_toggle":"status-only: PureVPN CLI exposes no kill-switch command"},
      "manual_wireguard_profiles":"CLI has no profile/config command; daemon generates endpoint per connection. Manual profiles are generated in PureVPN Member Area Manual Configuration and must be activated promptly (guides state 30 min, one older guide 5 min). No key handled in TriGate.",
      "login_method":"Official CLI login is device OAuth activation code + complete URL in browser. CLI has no username/password form. Manual VPN credentials are a separate fallback in Coolify environment only, never UI/chat fields."}

def agent_action(action, body):
    body = body or {}
    if action != "logs": log_event(f"action {action} start region={body.get('region','')} protocol={body.get('protocol','')}")
    try:
        result=_agent_action(action,body)
    except Exception as e:
        log_event(f"action {action} exception {e}"); raise
    if action != "logs": log_event(f"action {action} done ok={result.get('ok') if isinstance(result,dict) else '?'}")
    return result
def _agent_action(action, body):
    body = body or {}
    if action == "diagnostics": return diagnostics()
    if action == "endpoints": return endpoints_profiles()
    if action == "version": return run_cli(["--version"], 20)
    if action == "help": return run_cli(["--help"], 20)
    if action == "account": return run_cli(["-a"], 30)
    if action == "info":
        r = run_cli(["-n"], 30); r["wireguard"] = wg_state(); return r
    if action == "status":
        return {"ok": True, "account": run_cli(["-a"], 30), "info": run_cli(["-n"], 30),
                "version": run_cli(["--version"], 20), "wireguard": wg_state(),
                "wireguard_regions": {"working": ["US","AE","NL"],
                  "handshake_fails": ["IN","DE","GB","SG","TR","JP","EG"],
                  "note": "Region-dependent upstream provisioning, ticket 2344420; judged by handshake+counters."}}
    if action == "locations":
        r = run_cli(["-l"], 60); r["regions"] = parse_locations(r["output"])
        if body.get("pf_only"): r["regions"] = [x for x in r["regions"] if x["pf"]]
        return r
    if action == "protocols":
        r = run_cli(["-s"], 30); r["protocols"] = PROTOCOLS
        r["unsupported"] = []
        r["note"] = "TCP, UDP and WireGuard supported."
        return r
    if action == "protocol_set":
        p = body.get("protocol")
        if p not in PROTOCOLS: return {"ok": False, "error": f"{p} is not supported by this PureVPN client. Supported protocols: TCP, UDP, WireGuard."}
        return run_cli(["-p", p], 60)
    if action == "connect":
        iso = str(body.get("region", "")).upper(); proto = body.get("protocol")
        if not ISO_RE.match(iso): return {"ok": False, "error": "region must be 2-letter ISO code"}
        if proto and proto not in PROTOCOLS:
            return {"ok": False, "error": f"{proto} is not supported by this PureVPN client. Supported protocols: TCP, UDP, WireGuard. Choose UDP or TCP and connect again."}
        steps, clean = ensure_disconnected()
        if proto:
            r = run_cli(["-p", proto], 60); steps.append(r)
            if not r["ok"]: return {"ok": False, "steps": steps, "cleanup": clean,
                                     "error": f"Could not set protocol {proto}.", "info": run_cli(["-n"], 30)}
        last = None
        for attempt in (1, 2):
            last = connect_wireguard(iso) if proto == "WireGuard" else run_cli(["-c", iso], 80)
            steps.append(last)
            info = run_cli(["-n"], 30)
            if proto == "WireGuard" and last.get("wireguard", {}).get("working"):
                return {"ok": True, "attempts": attempt, "steps": steps, "cleanup": clean,
                        "info": info, "wireguard": last["wireguard"]}
            if _connected(info["output"]):
                return {"ok": True, "attempts": attempt, "steps": steps, "cleanup": clean, "info": info}
            # failed attempt may leave stale session; clean before retry
            _, clean2 = ensure_disconnected(); clean = clean2
        return {"ok": False, "attempts": 2, "steps": steps, "cleanup": clean,
                "error": f"Could not connect to {iso} over {proto or 'current protocol'} after 2 attempts. "
                         "The PureVPN server may be busy; try again or choose another region.",
                "info": run_cli(["-n"], 30)}
    if action == "disconnect":
        steps, clean = ensure_disconnected()
        info = run_cli(["-n"], 30)
        return {"ok": not _connected(info["output"]), "steps": steps, "cleanup": clean, "info": info}
    if action == "recommended":
        proto = body.get("protocol")
        if proto and proto not in PROTOCOLS:
            return {"ok": False, "error": f"{proto} is not supported by this PureVPN client. Supported protocols: TCP, UDP, WireGuard."}
        steps, clean = ensure_disconnected()
        if proto: steps.append(run_cli(["-p", proto], 60))
        steps.append(run_cli(["-r"], 80))
        return {"ok": steps[-1]["ok"], "steps": steps, "info": run_cli(["-n"], 30)}
    if action == "logout":
        # CLI -o while connected reports finished but session stays logged in
        # (proven live 2026-12-21); disconnect first, then logout, verify.
        steps, clean = ensure_disconnected()
        r = run_cli(["-o"], 60); steps.append(r)
        acct = run_cli(["-a"], 30)
        logged_out = not (re.search(r"active|paid", acct["output"], re.I) and "unable" not in acct["output"].lower())
        return {"ok": bool(r["ok"] and logged_out), "steps": steps, "cleanup": clean,
                "account": acct, "logged_out": logged_out,
                **({} if logged_out else {"error": "Logout did not clear the session; account still active."})}
    if action == "login_start":
        acct = run_cli(["-a"], 30)
        if re.search(r"active|paid|expir", acct["output"], re.I) and "unable" not in acct["output"].lower():
            return {"ok": True, "already_logged_in": True, "account": acct}
        log = "/tmp/login-complete.log"
        with open(log, "w") as f:
            subprocess.Popen(["timeout", "900", CLI, "-i"], stdout=f, stderr=subprocess.STDOUT)
        code = None
        for _ in range(60):
            time.sleep(1)
            try: txt = open(log).read()
            except Exception: txt = ""
            m = re.search(r"user_code=(\d{6})", txt)
            if m: code = m.group(1); break
        if not code: return {"ok": False, "error": "no code in login log", "output": scrub(open(log).read() if os.path.exists(log) else "")}
        return {"ok": True, "code": code,
                "complete_url": f"https://purevpn.fusionauth.io/oauth2/device?client_id={CLIENT_ID}&tenantId={TENANT_ID}&user_code={code}",
                "note": "Internal CLI timeout observed about 6 minutes; activate immediately."}
    if action == "login_status":
        log = "/tmp/login-complete.log"
        txt = open(log).read() if os.path.exists(log) else ""
        return {"ok": True, "log_tail": scrub(txt[-3000:]), "account": run_cli(["-a"], 30)}
    if action == "latency":
        try:
            p = subprocess.run(["ping", "-c", "5", "-W", "3", "1.1.1.1"], capture_output=True, text=True, timeout=30)
            out = p.stdout + p.stderr
            m = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)", out)
            return {"ok": p.returncode == 0, "output": scrub(out),
                    "avg_ms": float(m.group(2)) if m else None,
                    "min_ms": float(m.group(1)) if m else None, "max_ms": float(m.group(3)) if m else None}
        except Exception as e: return {"ok": False, "error": scrub(e)}
    if action == "inbound_test": return {"ok": True, **inbound_start(),
        "note": "Listeners open 30s on PF ports; test exit_ip:port externally, then inbound_status."}
    if action == "inbound_status": return {"ok": True, **_inbound}
    if action == "logs":
        out = ["TriGate agent action log (scrubbed, last 100):"] + list(_LOG[-100:])
        for path in ["/tmp/login-complete.log"]:
            if os.path.exists(path): out.append(path + ":\n" + open(path).read()[-2000:])
        return {"ok": True, "output": scrub("\n".join(out)), "lines": len(_LOG)}
    return {"ok": False, "error": f"unknown action {action}"}

TOOLS = [
 ("purevpn_status", "Account + connection info + version", {}),
 ("purevpn_account", "Account info (scrubbed)", {}),
 ("purevpn_info", "Connection info", {}),
 ("purevpn_locations", "List regions; pf_only filters port-forwarding regions", {"pf_only": {"type": "boolean"}}),
 ("purevpn_protocols", "List supported protocols (TCP, UDP, WireGuard)", {}),
 ("purevpn_protocol_set", "Set protocol", {"protocol": {"type": "string", "enum": PROTOCOLS}}),
 ("purevpn_connect", "Connect region ISO, optional protocol", {"region": {"type": "string"}, "protocol": {"type": "string", "enum": PROTOCOLS}}),
 ("purevpn_disconnect", "Disconnect", {}),
 ("purevpn_recommended", "Connect recommended location", {"protocol": {"type": "string", "enum": PROTOCOLS}}),
 ("purevpn_login_start", "Start device login; returns complete activation URL + code", {}),
 ("purevpn_login_status", "Login log tail + account", {}),
 ("purevpn_logout", "Logout", {}),
 ("purevpn_latency", "Ping latency through current route", {}),
 ("purevpn_inbound_test", "Open PF port listeners 30s, return exit IP", {}),
 ("purevpn_inbound_status", "Inbound listener connection counts", {}),
 ("purevpn_logs", "Scrubbed log tail", {}),
 ("purevpn_version", "CLI version", {}),
 ("purevpn_help", "CLI help", {}),
 ("purevpn_endpoints", "Scrubbed UDP/TCP/WireGuard endpoints and daemon-generated profiles; kill-switch status", {}),
]
TOOL_ACTION = {t[0]: t[0].replace("purevpn_", "") for t in TOOLS}
TOOL_ACTION.update({"purevpn_protocol_set": "protocol_set", "purevpn_login_start": "login_start",
                    "purevpn_login_status": "login_status", "purevpn_inbound_test": "inbound_test",
                    "purevpn_inbound_status": "inbound_status"})

def call_agent(action, body):
    req = urllib.request.Request(AGENT_URL + "/agent/" + action,
        data=json.dumps(body or {}).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
    try:
        with urllib.request.urlopen(req, timeout=300) as r: return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {"ok": False, "error": f"agent HTTP {e.code}", "output": scrub(e.read().decode(errors="ignore"))}
    except Exception as e:
        return {"ok": False, "error": scrub(e)}

HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>PureVPN CLI</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--tx:#14202b;--mut:#5b6b7a;--acc:#0b6bcb;--ok:#137333;--bad:#b3261e;--bd:#d8dee5}
@media(prefers-color-scheme:dark){:root{--bg:#10161c;--card:#18222c;--tx:#e8eef4;--mut:#9db0c0;--bd:#2a3947}}
body.dark{--bg:#10161c;--card:#18222c;--tx:#e8eef4;--mut:#9db0c0;--bd:#2a3947}
body{margin:0;font-family:system-ui,sans-serif;background:var(--bg);color:var(--tx)}
.wrap{max-width:1080px;margin:auto;padding:16px}header{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.card{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:16px;margin:12px 0}
button,select,input{font:inherit;padding:9px 13px;border-radius:9px;border:1px solid var(--bd);background:var(--card);color:var(--tx)}
button{background:var(--acc);color:#fff;border:0;cursor:pointer}button.ghost{background:transparent;color:var(--tx);border:1px solid var(--bd)}
button:disabled{opacity:.5}pre{white-space:pre-wrap;word-break:break-word;background:var(--bg);padding:12px;border-radius:10px;max-height:300px;overflow:auto}
table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid var(--bd);text-align:left}
.pf{color:var(--ok);font-weight:700}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
@media(max-width:640px){td:nth-child(3),th:nth-child(3){display:none}}
</style></head><body><div class="wrap">
<header><h1>PureVPN CLI</h1><div class="row"><button class="ghost" onclick="document.body.classList.toggle('dark')">Theme</button>
<button class="ghost" onclick="loadAll()">Refresh</button></div></header>
<div class="card" id="loginCard" style="display:none"><h2>Sign in</h2>
<p>Enter the package token from Coolify environment variables.</p>
<div class="row"><input id="tok" type="password" placeholder="Package token" autocomplete="current-password">
<button onclick="doLogin()">Sign in</button></div></div>
<main id="main" style="display:none">
<div class="card"><h2>Status</h2><pre id="status">Loading…</pre>
<div class="row"><label>Protocol <select id="proto"><option>UDP</option><option>TCP</option></select></label>
<button onclick="act('protocol_set',{protocol:proto()})">Set protocol</button>
<button onclick="act('recommended',{protocol:proto()})">Recommended</button>
<button class="ghost" onclick="act('disconnect')">Disconnect</button>
<button class="ghost" onclick="act('latency')">Latency</button>
<button class="ghost" onclick="act('inbound_test')">Inbound test</button>
<button class="ghost" onclick="act('inbound_status')">Inbound counts</button></div></div>
<div class="card"><h2>Account &amp; activation</h2><pre id="account">…</pre>
<div class="row"><button onclick="loginStart()">Start login / get activation code</button>
<button class="ghost" onclick="act('login_status')">Login status</button>
<button class="ghost" onclick="if(confirm('Logout?'))act('logout')">Logout</button></div>
<p id="activation"></p></div>
<div class="card"><h2>Regions</h2><label><input type="checkbox" id="pfOnly" checked onchange="renderRegions()"> Port-forwarding only</label>
<table><thead><tr><th>Region</th><th>ISO</th><th>Tags</th><th></th></tr></thead><tbody id="regions"></tbody></table></div>
<div class="card"><h2>Output / logs</h2><pre id="out">Ready.</pre>
<button class="ghost" onclick="act('logs')">Load logs</button></div>
</main></div><script>
let regions=[];
const proto=()=>document.getElementById('proto').value;
async function api(action,body={}){const r=await fetch('/api/'+action,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 if(r.status===401){showLogin();throw new Error('unauthorized')} return r.json()}
function showLogin(){loginCard.style.display='block';main.style.display='none'}
async function doLogin(){const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token:tok.value})});
 if(r.ok){loginCard.style.display='none';main.style.display='block';loadAll()}else alert('Wrong token')}
async function act(a,b={}){out.textContent='Running '+a+'…';try{const r=await api(a,b);out.textContent=JSON.stringify(r,null,2);loadStatus()}catch(e){out.textContent=e}}
async function loginStart(){const r=await api('login_start');out.textContent=JSON.stringify(r,null,2);
 if(r.complete_url)activation.innerHTML='Activate within about 6 minutes: <a href="'+r.complete_url+'" target="_blank" rel="noopener">'+r.complete_url+'</a> Code: <b>'+r.code+'</b>'}
async function loadStatus(){try{const s=await api('status');
 document.getElementById('status').textContent=(s.info?.output||'')+'\n'+(s.version?.output||'');
 account.textContent=s.account?.output||''}catch(e){}}
function renderRegions(){regionsEl=document.getElementById('regions');
 regionsEl.innerHTML=regions.filter(r=>!pfOnly.checked||r.pf).map(r=>
 `<tr><td>${r.name}</td><td>${r.iso}</td><td class="${r.pf?'pf':''}">${r.tags.join(', ')}</td>
 <td><button onclick="act('connect',{region:'${r.iso}',protocol:proto()})">Connect</button></td></tr>`).join('')}
async function loadAll(){await loadStatus();const r=await api('locations');regions=r.regions||[];renderRegions()}
fetch('/api/status',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})
 .then(r=>{if(r.ok){main.style.display='block';loadAll()}else showLogin()});
</script></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj, code=200, extra=None):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        try: return json.loads(self.rfile.read(n) or b"{}")
        except Exception: return {}
    def authed(self):
        if not TOKEN: return False
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer ") and hmac.compare_digest(auth[7:], TOKEN): return True
        c = SimpleCookie(self.headers.get("Cookie", ""))
        if "pkg" in c:
            expect = hmac.new(TOKEN.encode(), b"purevpn-ui", hashlib.sha256).hexdigest()
            return hmac.compare_digest(c["pkg"].value, expect)
        return False
    def do_GET(self):
        if MODE == "ui" and self.path in ("/", "/index.html"):
            b = HTML.encode(); self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return
        if self.path == "/health": return self.send_json({"ok": True, "mode": MODE})
        self.send_json({"ok": False, "error": "not found"}, 404)
    def do_POST(self):
        body = self.body()
        if MODE == "agent":
            if not self.authed(): return self.send_json({"ok": False, "error": "unauthorized"}, 401)
            m = re.match(r"^/agent/([a-z_]+)$", self.path)
            if not m: return self.send_json({"ok": False, "error": "not found"}, 404)
            return self.send_json(agent_action(m.group(1), body))
        # ui mode
        if self.path == "/login":
            if TOKEN and hmac.compare_digest(str(body.get("token", "")), TOKEN):
                v = hmac.new(TOKEN.encode(), b"purevpn-ui", hashlib.sha256).hexdigest()
                return self.send_json({"ok": True}, extra={"Set-Cookie": f"pkg={v}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400"})
            return self.send_json({"ok": False, "error": "wrong token"}, 401)
        if not self.authed(): return self.send_json({"ok": False, "error": "unauthorized"}, 401)
        if self.path == "/mcp": return self.mcp(body)
        m = re.match(r"^/api/([a-z_]+)$", self.path)
        if m: return self.send_json(call_agent(m.group(1), body))
        self.send_json({"ok": False, "error": "not found"}, 404)
    def mcp(self, req):
        method, rid = req.get("method"), req.get("id")
        def result(r): self.send_json({"jsonrpc": "2.0", "id": rid, "result": r})
        if method == "initialize":
            return result({"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                           "serverInfo": {"name": "purevpn-cli", "version": "1.0.0"}})
        if method == "notifications/initialized": return self.send_json({}, 202)
        if method == "ping": return result({})
        if method == "tools/list":
            return result({"tools": [{"name": n, "description": d,
                "inputSchema": {"type": "object", "properties": props,
                                "required": ["region"] if n == "purevpn_connect" else
                                            ["protocol"] if n == "purevpn_protocol_set" else []}}
                for n, d, props in TOOLS]})
        if method == "tools/call":
            name = (req.get("params") or {}).get("name")
            args = (req.get("params") or {}).get("arguments") or {}
            if name not in TOOL_ACTION:
                return self.send_json({"jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32602, "message": "unknown tool"}})
            out = call_agent(TOOL_ACTION[name], args)
            return result({"content": [{"type": "text", "text": json.dumps(out, indent=2)}],
                           "isError": not out.get("ok", False)})
        return self.send_json({"jsonrpc": "2.0", "id": rid,
            "error": {"code": -32601, "message": "method not found"}})

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "18089" if MODE == "agent" else "8080"))
    print(f"mode={MODE} port={port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
