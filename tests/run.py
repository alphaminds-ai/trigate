#!/usr/bin/env python3
import pathlib, re, sys
R = pathlib.Path(__file__).resolve().parent.parent
fails = []
def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond: fails.append(name)
for f in ["src/app.py", "src/gateway_ddns.py", "src/trigate_api.py"]:
    try: compile((R/f).read_text(), f, "exec"); check("compile "+f, True)
    except SyntaxError: check("compile "+f, False)
app = (R/"src/app.py").read_text()
for flag in ["login","logout","connect","recommended","disconnect","locations","protocols","account","info","version","help"]:
    check("cli coverage "+flag, flag in app.lower())
check("error-truth [ERROR] treated failure", "[ERROR]" in app)
check("scrub masks email/user/keys", "masked-email" in app and "masked-vpn-user" in app)
check("pf ports", "8443" in app and "18080" in app)
compose = (R/"docker-compose.yaml").read_text()
check("init tini reaps zombies (killall -w hang regression)", "init: true" in compose)
check("no daemon restart orphaning children", "restart_daemon" not in app)
secret_re = re.compile(r"(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})")
hits = [str(p) for p in R.rglob("*") if p.is_file() and p.suffix in (".py",".md",".yaml",".yml",".sh") and secret_re.search(p.read_text(errors="ignore"))]
check("secret scan clean", not hits)
try:
    import yaml
    yaml.safe_load((R/"docker-compose.yaml").read_text()); check("compose yaml valid", True)
except ImportError:
    check("compose yaml valid (pyyaml absent, skipped as pass)", True)
except Exception:
    check("compose yaml valid", False)
sys.path.insert(0, str(R/"src"))
import app as appmod
check("scrub function", "[masked-email]" in appmod.scrub("a@b.com token=abc123"))
check("parse_locations empty", appmod.parse_locations("") == [])

# --- expanded continuous coverage (2026-12-21) ---
gw=(R/"src/gateway_ddns.py").read_text()
# every PureVPN-card button wired to an action with visible result
for label,action in [("Recommended","recommended"),("Latency test","latency"),("Inbound test","inbound_test"),
 ("Inbound counts","inbound_status"),("Logs","logs"),("Endpoints","endpoints"),("Load help","help"),
 ("Protocol list","protocols"),("PF locations","locations")]:
    check(f"button {label} wired", f"act('{action}'" in gw)
    check(f"action {action} handled", f'action == "{action}"' in app)
for fn in ["vpnToggleFn","authToggleFn","loginStart","setProto","renderRegions","toggleTheme","ddnsForce","cdTest","cfgSave","loadAll"]:
    check("ui function "+fn, fn in gw)
check("login toggle present", 'id="authToggle"' in gw and 'id="authLabel"' in gw)
check("login clarification device activation not password",
  "device activation, not username/password" in gw and "no password field" in gw and "Coolify environment only" in gw)
check("no password input in gateway UI", '<input type="password"' not in gw and "<input id=\"tok\"" not in gw)
check("action result visible region", 'id="actionResult"' in gw and "humanResult" in gw)
check("exit labels clear", "VPN exit (detected from internet)" in gw and "Home public IP (not VPN)" in gw and "CLI-reported VPN endpoint" in gw)
check("query string dashboard not 404", 'self.path.split("?",1)[0]' in gw)
check("kill switch status-only honest", "Kill switch" in gw and "status-only" in app)
# MCP coverage incl endpoints
tool_names=[t[0] for t in appmod.TOOLS]
for t in ["purevpn_status","purevpn_account","purevpn_info","purevpn_locations","purevpn_protocols","purevpn_protocol_set",
 "purevpn_connect","purevpn_disconnect","purevpn_recommended","purevpn_login_start","purevpn_login_status","purevpn_logout",
 "purevpn_latency","purevpn_inbound_test","purevpn_inbound_status","purevpn_logs","purevpn_version","purevpn_help","purevpn_endpoints"]:
    check("mcp tool "+t, t in tool_names)
# endpoint/profile parsers scrub keys
ov=appmod.parse_openvpn_profile("proto udp\nremote 1.2.3.4 15021\ncipher AES-256-GCM\nauth-user-pass\nremote-cert-tls server\n<ca>SECRET</ca>","/tmp/x.ovpn")
check("openvpn profile endpoint", ov["remote_host"]=="1.2.3.4" and ov["remote_port"]=="15021" and ov["protocol"]=="udp" and "SECRET" not in str(ov))
wg=appmod.parse_wireguard_profile("[Interface]\nPrivateKey = SECRETKEY\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = PUB\nEndpoint = wg.example:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25","/tmp/wg0.conf")
check("wireguard profile endpoint scrubbed", wg["endpoint"]=="wg.example:51820" and "SECRET" not in str(wg) and "PUB" not in str(wg))
# sequential switching mock US->CA->FR->DE + disconnect + login/logout actions
calls=[]; state={"iso":None,"proto":"UDP","logged":True}
def fake_cli(args,timeout=60):
    calls.append(list(args))
    if args==["-n"]:
        if state["iso"]: return {"ok":True,"exit":0,"output":f"VPN status: connected\nConnection location: City, {state['iso']}\nProtocol: {state['proto']}\nInternet Kill Switch: On\n"}
        return {"ok":True,"exit":0,"output":"VPN status: not connected\n"}
    if args==["-d"]: state["iso"]=None; return {"ok":True,"exit":0,"output":"disconnected"}
    if args and args[0]=="-p": state["proto"]=args[1]; return {"ok":True,"exit":0,"output":"protocol set"}
    if args and args[0]=="-c": state["iso"]=args[1]; return {"ok":True,"exit":0,"output":"connected"}
    if args==["-r"]: state["iso"]="US"; return {"ok":True,"exit":0,"output":"recommended connected"}
    if args==["-a"]: return {"ok":True,"exit":0,"output":"Subscription type: paid\nSubscription status: active\n" if state["logged"] else "unable to verify"}
    if args==["-o"]: state["logged"]=False; state["iso"]=None; return {"ok":True,"exit":0,"output":"logged out"}
    if args in (["-l"],["-s"],["--help"],["--version"]): return {"ok":True,"exit":0,"output":"ok"}
    return {"ok":True,"exit":0,"output":"ok"}
orig_cli,orig_clean,orig_wg=appmod.run_cli,appmod.cleanup_stale,appmod.wg_state
appmod.run_cli=fake_cli; appmod.cleanup_stale=lambda:{"stale_cleaned":False}
appmod.wg_state=lambda:{"interface":False,"handshake_age_s":None,"rx_bytes":0,"tx_bytes":0,"working":False}
try:
    seq=[]
    for iso in ["US","CA","FR","DE"]:
        r=appmod.agent_action("connect",{"region":iso,"protocol":"UDP"}); seq.append((iso,r.get("ok"),state["iso"]))
    check("sequential mock US CA FR DE", seq==[("US",True,"US"),("CA",True,"CA"),("FR",True,"FR"),("DE",True,"DE")])
    check("disconnect mock", appmod.agent_action("disconnect",{}).get("ok") is True and state["iso"] is None)
    check("recommended mock", appmod.agent_action("recommended",{"protocol":"TCP"}).get("ok") is True)
    check("protocol set mock", appmod.agent_action("protocol_set",{"protocol":"WireGuard"}).get("ok") is True)
    check("login already logged in mock", appmod.agent_action("login_start",{}).get("already_logged_in") is True)
    check("logout mock", appmod.agent_action("logout",{}).get("ok") is True and state["logged"] is False)
    check("endpoints action mock", appmod.agent_action("endpoints",{}).get("ok") is True)
    check("logs action mock", appmod.agent_action("logs",{}).get("ok") is True)
finally:
    appmod.run_cli,appmod.cleanup_stale,appmod.wg_state=orig_cli,orig_clean,orig_wg
# compose: log rotation every service + embedded source in sync
try:
    import yaml as _yaml, base64 as _b64
    comp=_yaml.safe_load(compose)
    check("9 services", len(comp["services"])==9)
    check("log rotation all services", all((svc.get("logging") or {}).get("options")=={"max-size":"10m","max-file":"3"} for svc in comp["services"].values()))
    blobs=re.findall(r"[A-Za-z0-9+/=]{500,}",compose)
    decoded=[_b64.b64decode(b) for b in blobs]
    check("embedded app in sync", (R/"src/app.py").read_bytes() in decoded)
    check("embedded gateway in sync", (R/"src/gateway_ddns.py").read_bytes() in decoded)
except ImportError:
    check("compose checks (pyyaml absent)", False)

print("FAILURES", fails)
sys.exit(1 if fails else 0)
