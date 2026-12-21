#!/usr/bin/env python3
"""Configurable Cloudflare DDNS updater + gateway panel/MCP extension.
No site domain is hardcoded: zone/record/hostnames come from Coolify env
or UI/MCP settings (settings.json on shared volume, token excluded)."""
import json, os, re, threading, time, urllib.request, urllib.error, hashlib, hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie

MODE = os.environ.get("MODE", "gateway")
TOKEN = os.environ.get("PACKAGE_TOKEN", "")
UI_UPSTREAM = os.environ.get("UI_UPSTREAM", "http://mcp-ui:8080").rstrip("/")
DDNS_URL = os.environ.get("DDNS_URL", "http://purevpn-cli:18090").rstrip("/")
STATE_DIR = os.environ.get("STATE_DIR", "/state")
SETTINGS_PATH = os.path.join(STATE_DIR, "settings.json")

CONFIG_KEYS = {
    "CF_DDNS_ZONE": str, "CF_DDNS_RECORD_NAME": str, "CF_DDNS_TTL": int,
    "CF_DDNS_PROXIED": bool, "CF_DDNS_CHECK_INTERVAL": int,
    "EXIT_DETECTION_URL": str, "CF_API_BASE": str, "CF_DOH_URL": str,
    "TRAEFIK_HOST_RULE_DOMAIN": str, "QWEN_PUBLIC_HOSTNAME": str,
    "CONTROLD_ROLLBACK_HOSTNAME": str,
    "DDNS_ENABLED": bool, "DDNS_DRY_RUN": bool,
    "CONTROLD_ENABLED": bool, "HEARTBEAT_ENABLED": bool,
    "CONTROLD_API_BASE": str, "CONTROLD_LISTEN": str,
    "CONTROLD_HEARTBEAT_HOST": str, "CONTROLD_HEARTBEAT_INTERVAL": int,
}
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I)

def env_config():
    c = {}
    for k, typ in CONFIG_KEYS.items():
        v = os.environ.get(k, "")
        if typ is int:
            try: c[k] = int(v)
            except Exception: c[k] = 60
        elif typ is bool:
            c[k] = str(v).lower() in ("1", "true", "yes")
        else:
            c[k] = v
    return c

def load_config():
    c = env_config()
    for k, v in {"DDNS_ENABLED": True, "DDNS_DRY_RUN": True, "CONTROLD_ENABLED": True,
                 "HEARTBEAT_ENABLED": True, "CONTROLD_LISTEN": "127.0.0.1:5354",
                 "CONTROLD_HEARTBEAT_HOST": "verify.controld.com",
                 "CONTROLD_HEARTBEAT_INTERVAL": 60}.items():
        if k not in os.environ: c[k] = v
    try:
        with open(SETTINGS_PATH) as f:
            saved = json.load(f)
        for k in CONFIG_KEYS:
            if k in saved: c[k] = saved[k]
    except Exception:
        pass
    return c

def validate_config(updates):
    out, errors = {}, []
    for k, v in (updates or {}).items():
        if k not in CONFIG_KEYS:
            errors.append(f"unknown or forbidden key: {k}"); continue
        typ = CONFIG_KEYS[k]
        if typ is bool:
            if not isinstance(v, bool): errors.append(f"{k} must be boolean"); continue
            out[k] = v
        elif typ is int:
            try: v = int(v)
            except Exception: errors.append(f"{k} must be integer"); continue
            lo, hi = (15, 3600) if "INTERVAL" in k else (60, 86400)
            if not lo <= v <= hi: errors.append(f"{k} must be {lo}-{hi}"); continue
            out[k] = v
        else:
            v = str(v).strip()
            if "URL" in k or "BASE" in k:
                if v and not v.startswith("https://"): errors.append(f"{k} must be https URL"); continue
            elif v and not HOST_RE.match(v):
                errors.append(f"{k} must be a valid hostname"); continue
            out[k] = v
    return out, errors

def save_config(updates):
    clean, errors = validate_config(updates)
    if errors: return {"ok": False, "errors": errors}
    current = {}
    try:
        with open(SETTINGS_PATH) as f: current = json.load(f)
    except Exception: pass
    current.update(clean)
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = SETTINGS_PATH + ".tmp"
    with open(tmp, "w") as f: json.dump(current, f, indent=2)
    os.replace(tmp, SETTINGS_PATH)
    return {"ok": True, "config": load_config(),
            "note": "Token excluded. Updater picks changes up next check; Traefik/Qwen hostname changes also need Qwen service label update + redeploy."}

SECRETS_PATH = os.path.join(STATE_DIR, "secrets.json")
SECRET_KEYS = ["PACKAGE_TOKEN", "CF_DDNS_API_TOKEN", "CONTROLD_API_TOKEN",
               "CONTROLD_RESOLVER_ID", "PUREVPN_USER", "PUREVPN_PASSWORD"]
def load_secrets():
    try:
        with open(SECRETS_PATH) as f: return json.load(f)
    except Exception: return {}
def secret_value(key):
    return load_secrets().get(key) or os.environ.get(key, "")
def save_secrets(updates, clear=None):
    cur = load_secrets(); errors = []
    for k, v in (updates or {}).items():
        if k not in SECRET_KEYS: errors.append(f"unknown credential key: {k}"); continue
        v = str(v)
        if k == "CONTROLD_RESOLVER_ID" and v and not re.match(r"^[A-Za-z0-9_-]{4,64}$", v):
            errors.append("CONTROLD_RESOLVER_ID format invalid"); continue
        if v: cur[k] = v
    for k in (clear or []):
        if k in SECRET_KEYS: cur.pop(k, None)
    if errors: return {"ok": False, "errors": errors}
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = SECRETS_PATH + ".tmp"
    with open(tmp, "w") as f: json.dump(cur, f)
    os.chmod(tmp, 0o600); os.replace(tmp, SECRETS_PATH)
    return {"ok": True, "status": credential_status(),
            "note": "Write-only: values never returned. Resolver restarts on ID change; DDNS/ControlD API pick tokens up next check."}
def credential_status():
    return {k: {"set": bool(secret_value(k)), "masked": "********" if secret_value(k) else ""}
            for k in SECRET_KEYS}

def http_json(url, method="GET", body=None, headers=None, timeout=15):
    req = urllib.request.Request(url, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read() or b"{}")
        except Exception: return e.code, {"error": "non-json response"}
    except Exception as e:
        return None, {"error": str(e)[:300]}

def resolve_doh(cfg, name, rtype):
    if not name or not cfg.get("CF_DOH_URL"): return []
    url = cfg["CF_DOH_URL"].rstrip("/") + f"?name={name}&type={rtype}"
    code, data = http_json(url, headers={"Accept": "application/dns-json"}, timeout=10)
    if code != 200: return []
    return [a.get("data") for a in data.get("Answer", []) if a.get("data")]

# ---------------- DDNS updater mode ----------------
_state = {"exit_ip": None, "published": [], "published_cname": [], "vpn_connected": None,
          "last_check": None, "last_update": None, "api_result": "not run yet",
          "mismatch": None, "dry_run": True, "token_present": False, "checks": 0}

def vpn_connected():
    code, data = http_json("http://127.0.0.1:18089/agent/info", method="POST", body={},
                           headers={"Authorization": "Bearer " + TOKEN}, timeout=20)
    out = (data or {}).get("output", "")
    return "connected" in out.lower() and "not connected" not in out.lower()

def ddns_check(force=False):
    cfg = load_config()
    token = secret_value("CF_DDNS_API_TOKEN")
    _state.update(token_present=bool(token), dry_run=not bool(token),
                  last_check=time.strftime("%Y-%m-%dT%H:%M:%S%z"), checks=_state["checks"] + 1)
    # exit IP
    exit_ip = None
    if cfg.get("EXIT_DETECTION_URL"):
        try:
            with urllib.request.urlopen(cfg["EXIT_DETECTION_URL"], timeout=10) as r:
                cand = r.read().decode().strip()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", cand): exit_ip = cand
        except Exception as e:
            _state["api_result"] = f"exit detection failed: {str(e)[:200]}"
    _state["exit_ip"] = exit_ip
    _state["published"] = resolve_doh(cfg, cfg.get("CF_DDNS_RECORD_NAME"), "A")
    _state["published_cname"] = resolve_doh(cfg, cfg.get("CF_DDNS_RECORD_NAME"), "CNAME")
    try: _state["vpn_connected"] = vpn_connected()
    except Exception: _state["vpn_connected"] = None
    _state["mismatch"] = bool(exit_ip and exit_ip not in _state["published"])
    if not cfg.get("DDNS_ENABLED", True):
        _state["api_result"] = "updater disabled by toggle; no record change"
        return dict(_state, config=cfg)
    if cfg.get("DDNS_DRY_RUN", True):
        _state["dry_run"] = True
        _state["api_result"] = "dry-run toggle on; no record change"
        return dict(_state, config=cfg)
    if not token:
        _state["api_result"] = "dry-run: CF_DDNS_API_TOKEN not set in Coolify env; no record change"
        return dict(_state, config=cfg)
    if not _state["vpn_connected"]:
        _state["api_result"] = "skipped: VPN not connected; refusing to publish non-tunnel exit"
        return dict(_state, config=cfg)
    if not exit_ip or not cfg.get("CF_DDNS_ZONE") or not cfg.get("CF_DDNS_RECORD_NAME"):
        _state["api_result"] = "skipped: exit IP or zone/record config missing"
        return dict(_state, config=cfg)
    if not force and exit_ip in _state["published"] and not _state["published_cname"]:
        _state["api_result"] = "no change: published A record already matches exit"
        return dict(_state, config=cfg)
    hdr = {"Authorization": "Bearer " + token}
    base = cfg["CF_API_BASE"].rstrip("/")
    code, zones = http_json(f"{base}/zones?name={cfg['CF_DDNS_ZONE']}", headers=hdr)
    results = (zones or {}).get("result") or []
    if code != 200 or not results:
        _state["api_result"] = f"zone lookup failed HTTP {code}: {str(zones)[:300]}"
        return dict(_state, config=cfg)
    zid = results[0]["id"]
    code, recs = http_json(f"{base}/zones/{zid}/dns_records?name={cfg['CF_DDNS_RECORD_NAME']}", headers=hdr)
    existing = (recs or {}).get("result") or []
    payload = {"type": "A", "name": cfg["CF_DDNS_RECORD_NAME"], "content": exit_ip,
               "ttl": cfg["CF_DDNS_TTL"], "proxied": cfg["CF_DDNS_PROXIED"]}
    if existing:
        rid = existing[0]["id"]
        if existing[0].get("type") == "A" and existing[0].get("content") == exit_ip and not force:
            _state["api_result"] = "no change: Cloudflare record already matches exit"
            return dict(_state, config=cfg)
        code, resp = http_json(f"{base}/zones/{zid}/dns_records/{rid}", method="PUT", body=payload, headers=hdr)
    else:
        code, resp = http_json(f"{base}/zones/{zid}/dns_records", method="POST", body=payload, headers=hdr)
    if code in (200, 201) and (resp or {}).get("success"):
        _state["last_update"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        _state["api_result"] = f"updated A record to exit IP (HTTP {code})"
        _state["published"] = resolve_doh(cfg, cfg.get("CF_DDNS_RECORD_NAME"), "A")
        _state["published_cname"] = resolve_doh(cfg, cfg.get("CF_DDNS_RECORD_NAME"), "CNAME")
        _state["mismatch"] = exit_ip not in _state["published"]
    else:
        _state["api_result"] = f"record update failed HTTP {code}: {str(resp)[:300]}"
    return dict(_state, config=cfg)

def ddns_loop():
    while True:
        try: ddns_check()
        except Exception as e: _state["api_result"] = f"check error: {str(e)[:200]}"
        time.sleep(max(15, load_config().get("CF_DDNS_CHECK_INTERVAL", 60)))

# ---------------- gateway mode ----------------
PANEL = r"""
<div class="card" id="ddnsCard"><h2>Cloudflare DDNS</h2><pre id="ddnsStatus">Loading…</pre>
<div class="row"><button class="ghost" onclick="ddnsLoad()">Refresh DDNS</button>
<button onclick="ddnsForce()">Force update</button></div>
<h3>Configuration (token excluded, set in Coolify env)</h3>
<div id="ddnsConfig"></div>
<div class="row"><button onclick="ddnsSave()">Save configuration</button></div>
<p id="ddnsMsg"></p></div>
<script>
let ddnsCfg={};
async function ddnsLoad(){try{const r=await fetch('/ddns-api/status');const d=await r.json();
 document.getElementById('ddnsStatus').textContent=JSON.stringify(d,null,2);ddnsCfg=d.config||{};
 document.getElementById('ddnsConfig').innerHTML=Object.keys(ddnsCfg).map(k=>
  `<div class="row"><label style="min-width:240px">${k}</label><input data-cfg="${k}" value="${String(ddnsCfg[k]).replace(/"/g,'&quot;')}" style="flex:1"></div>`).join('');
 }catch(e){document.getElementById('ddnsStatus').textContent=String(e)}}
async function ddnsForce(){const r=await fetch('/ddns-api/force',{method:'POST'});ddnsMsg.textContent=JSON.stringify(await r.json());ddnsLoad()}
async function ddnsSave(){const updates={};document.querySelectorAll('[data-cfg]').forEach(i=>{let v=i.value;
 if(v==='true')v=true;else if(v==='false')v=false;else if(/^\d+$/.test(v))v=Number(v);updates[i.dataset.cfg]=v});
 const r=await fetch('/ddns-api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(updates)});
 ddnsMsg.textContent=JSON.stringify(await r.json());ddnsLoad()}
setTimeout(ddnsLoad,800);
</script>
"""

EXTRA_TOOLS = [
 ("ddns_status", "Cloudflare DDNS: exit IP, published record, mismatch, last check/update, API result, dry-run/token presence", {}),
 ("ddns_force_update", "Force DDNS check/update now (no-op dry-run without token or VPN)", {}),
 ("ddns_config_get", "Get DDNS/domain configuration (token excluded)", {}),
 ("ddns_config_set", "Set DDNS/domain configuration keys (token excluded, validated)", {"updates": {"type": "object"}}),
 ("controld_status", "Read-only rollback hostname resolution vs tunnel exit (no ctrld in package)", {}),
 ("controld_profiles", "ControlD profiles via API (token env, scrubbed)", {}),
 ("controld_devices", "ControlD devices/endpoints via API (scrubbed)", {}),
 ("controld_account", "ControlD account via API (scrubbed)", {}),
 ("controld_subscription", "ControlD billing subscriptions via API (scrubbed)", {}),
 ("controld_resolver_status", "Local ctrld resolver + heartbeat status", {}),
 ("controld_resolver_set", "Toggle local ctrld resolver on/off", {"enabled": {"type": "boolean"}}),
 ("controld_heartbeat_set", "Toggle ControlD heartbeat on/off", {"enabled": {"type": "boolean"}}),
 ("controld_test_query", "Test DNS query through local ctrld resolver", {}),
 ("ddns_set_enabled", "Toggle Cloudflare DDNS updater on/off", {"enabled": {"type": "boolean"}}),
 ("ddns_set_dry_run", "Toggle Cloudflare DDNS dry-run", {"enabled": {"type": "boolean"}}),
 ("cloudflare_record_read", "Read published DNS record + exit + mismatch (DDNS status)", {}),
 ("credential_status", "Write-only credential set/not-set status, masked, values never returned", {}),
 ("telemetry_status", "Aggregated VPN/Cloudflare/ControlD telemetry sample + latency", {}),
 ("telemetry_history", "Telemetry ring buffer, last 120 samples", {}),
 ("purevpn_connect_by_name", "Connect by country name or ISO code, optional protocol", {"name": {"type": "string"}, "protocol": {"type": "string", "enum": ["TCP", "UDP", "WireGuard"]}}),
]

def authed(handler):
    if not TOKEN: return False
    auth = handler.headers.get("Authorization", "")
    if auth.startswith("Bearer ") and hmac.compare_digest(auth[7:], TOKEN): return True
    c = SimpleCookie(handler.headers.get("Cookie", ""))
    if "pkg" in c:
        expect = hmac.new(TOKEN.encode(), b"purevpn-ui", hashlib.sha256).hexdigest()
        return hmac.compare_digest(c["pkg"].value, expect)
    return False

def proxy(handler, upstream, path, body=None):
    headers = {"Content-Type": handler.headers.get("Content-Type", "application/json")}
    if handler.headers.get("Authorization"): headers["Authorization"] = handler.headers["Authorization"]
    elif TOKEN and path.startswith("/api/"): headers["Authorization"] = "Bearer " + TOKEN
    if handler.headers.get("Cookie"): headers["Cookie"] = handler.headers["Cookie"]
    req = urllib.request.Request(upstream + path, method=handler.command,
        data=body if handler.command == "POST" else None, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.status, r.headers.get("Content-Type", "application/json"), r.read(), r.headers.get("Set-Cookie")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", "application/json"), e.read(), e.headers.get("Set-Cookie")
    except Exception as e:
        return 502, "application/json", json.dumps({"ok": False, "error": str(e)[:300]}).encode(), None

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_raw(self, code, ctype, body, cookie=None):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers(); self.wfile.write(body)
    def send_json(self, obj, code=200):
        self.send_raw(code, "application/json", json.dumps(obj).encode())
    def read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""
    def do_GET(self):
        self.path = self.path.split("?",1)[0]  # cache-bust query must not 404 the dashboard
        if self.path == "/health":
            return self.send_json({"ok": True, "mode": MODE})
        if MODE == "controld":
            if not authed(self): return self.send_json({"ok": False, "error": "unauthorized"}, 401)
            if self.path == "/status":
                cfg = load_config()
                _pub = {k: v for k, v in _cd.items() if not k.startswith("_")}
                try: _pub["log_tail"] = open(os.path.join(STATE_DIR, "ctrld.log"), "rb").read()[-1500:].decode(errors="ignore")
                except Exception: _pub["log_tail"] = ""
                return self.send_json({"ok": True, **_pub, "config": {k: cfg.get(k) for k in
                    ("CONTROLD_ENABLED", "HEARTBEAT_ENABLED", "CONTROLD_LISTEN", "CONTROLD_ROLLBACK_HOSTNAME")},
                    "resolver_id_present": bool(secret_value("CONTROLD_RESOLVER_ID")),
                    "api_token_present": bool(secret_value("CONTROLD_API_TOKEN")),
                    "rollback_resolved_a": resolve_doh(cfg, cfg.get("CONTROLD_ROLLBACK_HOSTNAME"), "A")})
            return self.send_json({"ok": False, "error": "not found"}, 404)
        if MODE == "ddns":
            if not authed(self): return self.send_json({"ok": False, "error": "unauthorized"}, 401)
            if self.path == "/status": return self.send_json({"ok": True, **_state, "config": load_config()})
            if self.path == "/config": return self.send_json({"ok": True, "config": load_config()})
            return self.send_json({"ok": False, "error": "not found"}, 404)
        # gateway
        if self.path in ("/", "/index.html"):
            return self.send_raw(200, "text/html; charset=utf-8", CONSOLIDATED_HTML.encode())
        if self.path.startswith("/controld-api/"):
            sub = self.path[len("/controld-api/"):]
            req = urllib.request.Request(CONTROLD_URL + "/" + sub, headers={"Authorization": "Bearer " + TOKEN})
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    return self.send_raw(r.status, "application/json", r.read())
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)[:300]}, 502)
        if self.path.startswith("/ddns-api/"):
            sub = self.path[len("/ddns-api/"):]
            code, ctype, body, _ = proxy(self, DDNS_URL, "/" + sub)
            # proxy() forwards user cookie; ddns also accepts bearer only via header injection below
            if code == 401:
                req = urllib.request.Request(DDNS_URL + "/" + sub, headers={"Authorization": "Bearer " + TOKEN})
                try:
                    with urllib.request.urlopen(req, timeout=30) as r: code, body = r.status, r.read()
                except Exception as e: code, body = 502, json.dumps({"ok": False, "error": str(e)[:200]}).encode()
            return self.send_raw(code, "application/json", body)
        code, ctype, body, cookie = proxy(self, UI_UPSTREAM, self.path)
        if self.path in ("/", "/index.html") and code == 200:
            html = body.decode(errors="ignore")
            if "</main>" in html: html = html.replace("</main>", PANEL + "</main>", 1)
            elif "</body>" in html: html = html.replace("</body>", PANEL + "</body>", 1)
            body = html.encode()
        self.send_raw(code, ctype, body, cookie)
    def do_POST(self):
        raw = self.read_body()
        try: body = json.loads(raw or b"{}")
        except Exception: body = {}
        if MODE == "controld":
            if not authed(self): return self.send_json({"ok": False, "error": "unauthorized"}, 401)
            if self.path == "/status":
                cfg = load_config()
                return self.send_json({"ok": True, **{k: v for k, v in _cd.items() if not k.startswith("_")}, "resolver_id_present": bool(secret_value("CONTROLD_RESOLVER_ID")),
                    "api_token_present": bool(secret_value("CONTROLD_API_TOKEN")),
                    "rollback_resolved_a": resolve_doh(cfg, cfg.get("CONTROLD_ROLLBACK_HOSTNAME"), "A")})
            if self.path == "/test":
                cfg = load_config(); listen = cfg.get("CONTROLD_LISTEN") or "127.0.0.1:5354"
                host, _, port = listen.rpartition(":")
                return self.send_json({"ok": True, "query": _dns_query(host or "127.0.0.1", int(port or 5354),
                    cfg.get("CONTROLD_HEARTBEAT_HOST") or "verify.controld.com"), **{k: v for k, v in _cd.items() if not k.startswith("_")}})
            if self.path in ("/profiles", "/devices", "/account", "/subscription"):
                path = {"profiles": "/profiles", "devices": "/devices",
                        "account": "/users", "subscription": "/billing/subscriptions"}[self.path[1:]]
                return self.send_json(controld_api(path))
            return self.send_json({"ok": False, "error": "not found"}, 404)
        if MODE == "ddns":
            if not authed(self): return self.send_json({"ok": False, "error": "unauthorized"}, 401)
            if self.path == "/force": return self.send_json({"ok": True, **ddns_check(force=True)})
            if self.path == "/config": return self.send_json(save_config(body))
            if self.path == "/status": return self.send_json({"ok": True, **_state, "config": load_config()})
            return self.send_json({"ok": False, "error": "not found"}, 404)
        if self.path.startswith("/telemetry/"):
            sub = self.path[len("/telemetry/"):]
            if sub == "history": return self.send_json({"ok": True, "samples": _telemetry})
            sample = telemetry_sample()
            lat = None
            try:
                up = self.upstream_mcp({"jsonrpc": "2.0", "id": 98, "method": "tools/call",
                    "params": {"name": "purevpn_latency", "arguments": {}}})
                lat = json.loads(up["result"]["content"][0]["text"]).get("avg_ms")
            except Exception: pass
            if lat is not None and _telemetry: _telemetry[-1]["latency_avg_ms"] = lat
            return self.send_json({"ok": True, "sample": sample, "latency_avg_ms": lat,
                "gaps": "CLI exposes no byte counters, reconnect count or uptime; state/exit/protocol from CLI info, latency from ping, inbound from listener counts."})
        if self.path.startswith("/credentials/"):
            sub = self.path[len("/credentials/"):]
            if sub == "status": return self.send_json({"ok": True, "status": credential_status()})
            if sub in ("set", "clear"):
                return self.send_json({"ok": False, "error": "credentials are Coolify env only; set there and redeploy"}, 403)
            return self.send_json({"ok": False, "error": "not found"}, 404)
        if self.path.startswith("/controld-api/"):
            sub = self.path[len("/controld-api/"):]
            req = urllib.request.Request(CONTROLD_URL + "/" + sub, method="POST", data=raw or b"{}",
                headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    return self.send_raw(r.status, "application/json", r.read())
            except urllib.error.HTTPError as e:
                return self.send_raw(e.code, "application/json", e.read())
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)[:300]}, 502)
        # gateway DDNS API
        if self.path.startswith("/ddns-api/") or self.path.startswith("/api/ddns_"):
            sub = self.path.split("/")[-1].replace("ddns_", "")
            if sub == "status": sub = "status"
            req = urllib.request.Request(DDNS_URL + "/" + sub, method="POST", data=raw or b"{}",
                headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    return self.send_raw(r.status, "application/json", r.read())
            except urllib.error.HTTPError as e:
                return self.send_raw(e.code, "application/json", e.read())
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)[:300]}, 502)
        if self.path == "/mcp" and authed(self):
            return self.mcp(raw, body)
        code, ctype, resp, cookie = proxy(self, UI_UPSTREAM, self.path, raw)
        self.send_raw(code, ctype, resp, cookie)
    def upstream_mcp(self, payload):
        req = urllib.request.Request(UI_UPSTREAM + "/mcp", method="POST",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.loads(r.read() or b"{}")
    def ddns_call(self, sub, payload=None):
        req = urllib.request.Request(DDNS_URL + "/" + sub, method="POST",
            data=json.dumps(payload or {}).encode(),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
        try:
            with urllib.request.urlopen(req, timeout=60) as r: return json.loads(r.read())
        except Exception as e: return {"ok": False, "error": str(e)[:300]}
    def mcp(self, raw, req):
        method, rid = req.get("method"), req.get("id")
        def result(obj): self.send_json({"jsonrpc": "2.0", "id": rid, "result": obj})
        def tool_result(obj): result({"content": [{"type": "text", "text": json.dumps(obj, indent=2)}],
                                      "isError": not obj.get("ok", True)})
        if method == "tools/list":
            up = self.upstream_mcp(req)
            tools = up.get("result", {}).get("tools", [])
            for n, d, props in EXTRA_TOOLS:
                tools.append({"name": n, "description": d,
                              "inputSchema": {"type": "object", "properties": props,
                                              "required": ["updates"] if n == "ddns_config_set" else ["name"] if n == "purevpn_connect_by_name" else []}})
            return result({"tools": tools})
        if method == "tools/call":
            name = (req.get("params") or {}).get("name")
            args = (req.get("params") or {}).get("arguments") or {}
            if name == "ddns_status": return tool_result(self.ddns_call("status"))
            if name == "ddns_force_update": return tool_result(self.ddns_call("force"))
            if name == "ddns_config_get": return tool_result(self.ddns_call("config"))
            if name == "ddns_config_set": return tool_result(self.ddns_call("config", args.get("updates") or {}))
            if name in ("controld_profiles", "controld_devices", "controld_account", "controld_subscription",
                        "controld_resolver_status", "controld_test_query"):
                sub = {"controld_profiles": "profiles", "controld_devices": "devices",
                       "controld_account": "account", "controld_subscription": "subscription",
                       "controld_resolver_status": "status", "controld_test_query": "test"}[name]
                req = urllib.request.Request(CONTROLD_URL + "/" + sub, method="POST", data=b"{}",
                    headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
                try:
                    with urllib.request.urlopen(req, timeout=60) as r: return tool_result(json.loads(r.read()))
                except Exception as e: return tool_result({"ok": False, "error": str(e)[:300]})
            if name == "controld_resolver_set":
                return tool_result(self.ddns_call("config", {"CONTROLD_ENABLED": bool(args.get("enabled"))}))
            if name == "controld_heartbeat_set":
                return tool_result(self.ddns_call("config", {"HEARTBEAT_ENABLED": bool(args.get("enabled"))}))
            if name == "ddns_set_enabled":
                return tool_result(self.ddns_call("config", {"DDNS_ENABLED": bool(args.get("enabled"))}))
            if name == "ddns_set_dry_run":
                return tool_result(self.ddns_call("config", {"DDNS_DRY_RUN": bool(args.get("enabled"))}))
            if name == "cloudflare_record_read":
                return tool_result(self.ddns_call("status"))
            if name == "telemetry_status":
                sample = telemetry_sample()
                return tool_result({"ok": True, "sample": sample,
                    "gaps": "CLI exposes no byte counters/reconnect count/uptime."})
            if name == "telemetry_history":
                return tool_result({"ok": True, "samples": _telemetry})
            if name == "credential_status":
                return tool_result({"ok": True, "status": credential_status(),
                    "note": "Secrets are set only in Coolify environment variables, then redeploy/restart. MCP and UI show masked status only."})
            if name == "controld_status":
                st = self.ddns_call("status"); cfg = st.get("config", {})
                host = cfg.get("CONTROLD_ROLLBACK_HOSTNAME", "")
                return tool_result({"ok": True, "rollback_hostname": host,
                    "resolved_a": resolve_doh(cfg, host, "A"), "exit_ip": st.get("exit_ip"),
                    "note": "Read-only; no ctrld container in package. Rollback path retained."})
            if name == "purevpn_connect_by_name":
                loc = self.upstream_mcp({"jsonrpc": "2.0", "id": 99, "method": "tools/call",
                    "params": {"name": "purevpn_locations", "arguments": {}}})
                try:
                    regions = json.loads(loc["result"]["content"][0]["text"]).get("regions", [])
                except Exception: regions = []
                q = str(args.get("name", "")).strip().lower()
                match = next((r for r in regions if r["iso"].lower() == q or r["name"].lower() == q), None)
                if not match:
                    return tool_result({"ok": False, "error": f"no region matching '{q}'",
                                        "available": [r["name"] for r in regions]})
                fwd = {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                       "params": {"name": "purevpn_connect",
                                  "arguments": {"region": match["iso"], "protocol": args.get("protocol")}}}
                return self.send_json(self.upstream_mcp(fwd))
            if name == "purevpn_protocols":
                up = self.upstream_mcp(req)
                try:
                    txt = up["result"]["content"][0]["text"]
                    obj = json.loads(txt)
                    obj["honesty_note"] = ("TCP/UDP working. WireGuard region-dependent: "
                        "handshake works US/UAE/Netherlands, fails IN/DE/GB/SG/TR/JP/EG "
                        "(ticket 2344420); judged by handshake+counters, not CLI return.")
                    up["result"]["content"][0]["text"] = json.dumps(obj, indent=2)
                except Exception: pass
                return self.send_json(up)
        code, ctype, resp, cookie = proxy(self, UI_UPSTREAM, "/mcp", raw)
        self.send_raw(code, ctype, resp, cookie)

import socket as _socket, struct as _struct, subprocess as _sp

CONTROLD_URL = os.environ.get("CONTROLD_URL", "http://purevpn-cli:18092").rstrip("/")
_cd = {"running": False, "pid": None, "last_heartbeat": None, "heartbeat_result": None,
       "started": None, "error": None}
_cd_proc = None

def _dns_query(server_host, server_port, qname):
    tid = 0x1234
    flags = 0x0100
    q = b"".join(bytes([len(x)]) + x.encode() for x in qname.split(".")) + b"\x00"
    pkt = _struct.pack(">HHHHHH", tid, flags, 1, 0, 0, 0) + q + _struct.pack(">HH", 1, 1)
    s = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM); s.settimeout(5)
    try:
        s.sendto(pkt, (server_host, server_port))
        data, _ = s.recvfrom(2048)
        ancount = _struct.unpack(">H", data[6:8])[0]
        return {"ok": True, "answers": ancount, "bytes": len(data)}
    except Exception as e:
        return {"ok": False, "error": str(e)[:200]}
    finally:
        s.close()

def controld_supervise():
    global _cd_proc
    last_hb = 0
    while True:
        cfg = load_config()
        resolver_id = secret_value("CONTROLD_RESOLVER_ID")
        want = bool(cfg.get("CONTROLD_ENABLED", True)) and bool(resolver_id)
        if want and _cd_proc is not None and _cd_proc.poll() is None and _cd.get("_resolver_fp") not in (None, hash(resolver_id)):
            _cd_proc.terminate()
            try: _cd_proc.wait(timeout=5)
            except Exception: _cd_proc.kill()
            _cd_proc = None
        if want and (_cd_proc is None or _cd_proc.poll() is not None):
            listen = cfg.get("CONTROLD_LISTEN") or "127.0.0.1:5354"
            upstream = "https://dns.controld.com/" + resolver_id
            try:
                _cd_proc = _sp.Popen(["/usr/local/bin/ctrld", "run",
                    f"--listen={listen}", f"--primary_upstream={upstream}"],
                    stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
                _cd.update(running=True, pid=_cd_proc.pid, _resolver_fp=hash(resolver_id),
                           started=time.strftime("%Y-%m-%dT%H:%M:%S%z"), error=None)
            except Exception as e:
                _cd.update(running=False, error=str(e)[:200])
        if not want and _cd_proc is not None and _cd_proc.poll() is None:
            _cd_proc.terminate()
            try: _cd_proc.wait(timeout=5)
            except Exception: _cd_proc.kill()
            _cd.update(running=False, pid=None)
        if _cd_proc is not None:
            _cd["running"] = _cd_proc.poll() is None
            _cd["pid"] = _cd_proc.pid if _cd["running"] else None
        if cfg.get("HEARTBEAT_ENABLED", True) and _cd["running"] and time.time() - last_hb >= max(15, cfg.get("CONTROLD_HEARTBEAT_INTERVAL", 60)):
            last_hb = time.time()
            listen = cfg.get("CONTROLD_LISTEN") or "127.0.0.1:5354"
            host, _, port = listen.rpartition(":")
            _cd["heartbeat_result"] = _dns_query(host or "127.0.0.1", int(port or 5354),
                                                 cfg.get("CONTROLD_HEARTBEAT_HOST") or "verify.controld.com")
            _cd["last_heartbeat"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        time.sleep(2)

def controld_api(path):
    token = secret_value("CONTROLD_API_TOKEN")
    cfg = load_config()
    base = (cfg.get("CONTROLD_API_BASE") or os.environ.get("CONTROLD_API_BASE", "")).rstrip("/")
    if not token:
        return {"ok": False, "token_present": False,
                "error": "CONTROLD_API_TOKEN not set in Coolify env (placeholder); enter a read token there"}
    if not base:
        return {"ok": False, "error": "CONTROLD_API_BASE not configured"}
    code, data = http_json(base + path, headers={"Authorization": "Bearer " + token}, timeout=20)
    txt = json.dumps(data)
    txt = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[masked-email]", txt)
    try: data = json.loads(txt)
    except Exception: pass
    return {"ok": code == 200, "http": code, "data": data}

_telemetry = []
_home_ip = {"ip": None, "ts": 0}
def home_public_ip():
    if _home_ip["ip"] and time.time() - _home_ip["ts"] < 300: return _home_ip["ip"]
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=8) as r:
            ip = r.read().decode().strip()
        if re.match(r"^[0-9.]+$", ip): _home_ip.update(ip=ip, ts=time.time())
    except Exception: pass
    return _home_ip["ip"]
def telemetry_sample(handler=None):
    sample = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "home_ip": home_public_ip()}
    try:
        dd = None
        req = urllib.request.Request(DDNS_URL + "/status", method="POST", data=b"{}",
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
        with urllib.request.urlopen(req, timeout=20) as r: dd = json.loads(r.read())
        sample["cloudflare"] = {k: dd.get(k) for k in
            ("exit_ip","published","published_cname","vpn_connected","mismatch","dry_run",
             "token_present","last_check","last_update","api_result","checks")}
    except Exception as e: sample["cloudflare"] = {"error": str(e)[:200]}
    try:
        req = urllib.request.Request(CONTROLD_URL + "/status", method="POST", data=b"{}",
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
        with urllib.request.urlopen(req, timeout=20) as r: cd = json.loads(r.read())
        sample["controld"] = {k: cd.get(k) for k in
            ("running","last_heartbeat","heartbeat_result","started","error",
             "resolver_id_present","api_token_present","rollback_resolved_a")}
    except Exception as e: sample["controld"] = {"error": str(e)[:200]}
    _telemetry.append(sample)
    del _telemetry[:-120]
    return sample

CONSOLIDATED_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>TriGate — PureVPN · Cloudflare DNS · ControlD</title>
<style>
/* Chilly Premium design tokens (chilly-premium main.css, V2 Premium):
   red #E30613, navy ink, Inter/Montserrat, radius 22/pill, soft shadows.
   Light default; dark via html[data-theme="dark"], persisted. */
:root{--chilly-red:#E30613;--chilly-red-dark:#B90510;--navy:#0A1628;--navy-2:#10233F;
--bg:#FBFCFE;--card:#FFFFFF;--surface-2:#EEF3F9;--tx:#0B1526;--mut:#52637A;--acc:#E30613;
--ok:#0B7A55;--bad:#B3261E;--bd:#E8EDF4;--input-bg:#FFFFFF;
--radius:22px;--radius-pill:999px;--shadow:0 18px 40px rgba(11,21,38,.08);--shadow-sm:0 10px 30px rgba(11,21,38,.05);
--font:"Inter",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
--font-display:"Montserrat","Inter",system-ui,-apple-system,sans-serif;color-scheme:light}
html[data-theme="dark"]{--bg:#071426;--card:#0D213E;--surface-2:#102845;--tx:#F2F6FC;--mut:#B3C2D6;
--bd:#1C3557;--input-bg:#0D213E;--ok:#34D399;--shadow:0 18px 40px rgba(0,0,0,.45);
--shadow-sm:0 10px 30px rgba(0,0,0,.35);color-scheme:dark}
*,*::before,*::after{box-sizing:border-box}html,body{overflow-x:clip;max-width:100%}
body{margin:0;font-family:var(--font);font-size:16px;line-height:1.6;background:var(--bg);color:var(--tx);-webkit-font-smoothing:antialiased;transition:background .2s ease,color .2s ease}
h1,h2,h3{font-family:var(--font-display);line-height:1.15;letter-spacing:-.01em}
h1{font-size:clamp(1.9rem,5vw,2.5rem)}h2{font-size:clamp(1.3rem,3.5vw,1.6rem);margin:.2em 0 .6em}
:focus-visible{outline:3px solid #1D4ED8;outline-offset:2px;border-radius:6px}
::selection{background:var(--chilly-red);color:#fff}
.wrap{max-width:980px;margin:auto;padding:14px clamp(16px,4vw,32px)}
header{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:10px 0 4px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:var(--radius);padding:18px;margin:12px 0;box-shadow:var(--shadow-sm);min-width:0;overflow-wrap:break-word}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(260px,100%),1fr));gap:12px;align-items:start}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:8px 0}
button,select,input{font:inherit}
button{display:inline-flex;align-items:center;justify-content:center;min-height:44px;padding:10px 20px;border-radius:var(--radius-pill);border:1px solid transparent;background:var(--chilly-red);color:#fff;font-weight:600;cursor:pointer;transition:background .15s ease,border-color .15s ease}
button:hover{background:var(--chilly-red-dark)}
button.ghost{background:transparent;color:var(--tx);border-color:var(--bd)}
button.ghost:hover{background:var(--surface-2);border-color:var(--mut)}
select,input[type="password"],input:not([type="checkbox"]){min-height:44px;padding:10px 14px;border:1px solid var(--bd);border-radius:14px;background:var(--input-bg);color:var(--tx);max-width:100%}
pre{white-space:pre-wrap;word-break:break-word;background:var(--surface-2);padding:12px;border-radius:14px;max-height:220px;overflow:auto;font-size:13px}
.switch{position:relative;width:48px;height:26px;flex:none;display:inline-block}
.switch input{opacity:0;width:0;height:0;position:absolute}
.slider{position:absolute;inset:0;background:#8a97a5;border-radius:var(--radius-pill);transition:.2s;cursor:pointer}
.slider:before{content:"";position:absolute;width:20px;height:20px;left:3px;top:3px;background:#fff;border-radius:50%;transition:.2s;box-shadow:0 2px 6px rgba(11,21,38,.25)}
.switch input:checked + .slider{background:var(--ok)}.switch input:checked + .slider:before{transform:translateX(22px)}
.switch input:focus-visible + .slider{outline:3px solid #1D4ED8;outline-offset:2px}
/* Prominent round Chilly-style theme toggle: pill track, sliding circle knob */
.theme-toggle{position:relative;width:68px;height:36px;flex:none;display:inline-block;cursor:pointer}
.theme-toggle input{opacity:0;width:0;height:0;position:absolute}
.theme-track{position:absolute;inset:0;display:flex;align-items:center;justify-content:space-between;
padding:0 9px;background:var(--surface-2);border:1px solid var(--bd);border-radius:var(--radius-pill);
box-shadow:var(--shadow-sm);transition:background .2s ease,border-color .2s ease}
.theme-track .ic{font-size:14px;line-height:1;pointer-events:none}
.theme-knob{position:absolute;top:3px;left:3px;width:28px;height:28px;border-radius:50%;
background:#fff;border:1px solid var(--bd);box-shadow:0 4px 12px rgba(11,21,38,.22);
display:flex;align-items:center;justify-content:center;font-size:15px;line-height:1;
transition:transform .25s ease,background .2s ease;pointer-events:none}
.theme-toggle input:checked + .theme-track{background:var(--navy-2);border-color:#1C3557}
.theme-toggle input:checked + .theme-track .theme-knob{transform:translateX(32px);background:var(--navy)}
.theme-toggle input:focus-visible + .theme-track{outline:3px solid #1D4ED8;outline-offset:2px}
label.tgl{display:flex;align-items:center;gap:8px}.mut{color:var(--mut)}details{margin-top:8px}
.svc summary .dot{font-size:15px}.svc summary .sum{color:var(--mut);font-size:14px;margin-left:auto;text-align:right}
.histwrap{display:grid;grid-template-columns:86px 1fr;gap:2px 8px;align-items:center;font-size:12px;color:var(--mut);margin-top:4px}
.strip{display:flex;gap:14px;flex-wrap:wrap;align-items:center}
.strip .metric{color:var(--mut);font-size:14px}.strip .metric b{color:var(--tx);font-weight:650}
.kv{display:grid;grid-template-columns:minmax(130px,42%) 1fr;gap:4px 12px;font-size:15px;margin:6px 0}
.kv dt{color:var(--mut)}.kv dd{margin:0;font-weight:560;overflow-wrap:anywhere}
details>summary{cursor:pointer;list-style:none;display:flex;justify-content:space-between;align-items:center;gap:10px}
details>summary::-webkit-details-marker{display:none}
details>summary::after{content:"▸";color:var(--mut);font-size:18px}
details[open]>summary::after{content:"▾"}
details>summary h2{margin:0}.note{font-size:13px;color:var(--mut);margin:6px 0 0}
.pill{min-height:40px;padding:8px 18px}.badge{font-size:12px;color:var(--mut);border:1px solid var(--bd);border-radius:999px;padding:4px 10px}
.cfg{display:grid;grid-template-columns:minmax(150px,240px) 1fr;gap:6px;align-items:center}
#regionSearch,#region{flex:1 1 100%;min-width:0;width:100%}
.action-result{border:1px solid var(--bd);background:var(--surface-2);border-radius:14px;padding:10px 14px;margin:8px 0;font-size:14px;overflow-wrap:anywhere}
.action-result:empty{display:none}button:disabled{opacity:.55;cursor:wait}
@media(max-width:560px){.cfg{grid-template-columns:1fr}header{align-items:flex-start}.kv{grid-template-columns:minmax(118px,44%) 1fr}}
</style>
<script>(function(){try{var t=localStorage.getItem('trigate-theme');
if(t==='dark'||(!t&&matchMedia('(prefers-color-scheme: dark)').matches))
document.documentElement.setAttribute('data-theme','dark')}catch(e){}})()</script></head><body><div class="wrap">
<header><div><h1 style="margin:0">TriGate</h1><div class="mut">PureVPN · Cloudflare DNS · ControlD</div></div>
<label class="theme-toggle" title="Toggle light / dark theme"><input type="checkbox" id="themeToggle" role="switch" aria-label="Dark theme" onchange="toggleTheme(this.checked)"><span class="theme-track"><span class="ic" aria-hidden="true">☀️</span><span class="ic" aria-hidden="true">🌙</span><span class="theme-knob" id="themeKnob" aria-hidden="true">☀️</span></span></label></header>
<p class="note">Tailnet-only page: no sign-in. Anyone on your tailnet can control TriGate; MCP still requires the package token. Upstream secrets stay in Coolify env.</p>
<main id="main">
<section class="card"><h2>Monitoring</h2>
<div class="strip"><span id="dotVpn">● VPN</span><span id="dotCf">● Cloudflare</span><span id="dotCd">● ControlD</span>
<span class="metric">Latency <b id="monLatency">—</b></span>
<span class="metric">VPN exit (internet) <b id="monExit">—</b></span><span class="metric">Home public IP <b id="monHome">—</b></span>
<span class="metric">Last check <b id="monCheck">—</b></span>
<span class="metric">Inbound listeners <b id="monInbound">—</b></span>
<label class="tgl"><span class="switch"><input type="checkbox" id="autoRefresh" checked onchange="refreshTimer()"><span class="slider"></span></span>Auto-refresh</label>
<select id="refreshSecs" onchange="refreshTimer()" aria-label="Refresh interval"><option>15</option><option selected>30</option><option>60</option></select><span class="mut">seconds</span></div>
<canvas id="spark" width="640" height="36" style="width:100%;height:36px" aria-label="Latency trend from native samples"></canvas>
<div class="histwrap" aria-label="Native status history"><span>VPN / DNS / ControlD history</span>
<canvas id="hist" width="640" height="42" style="width:100%;height:42px"></canvas></div>
<p class="note">Charts project native samples only: ping latency, VPN connected, DNS match, resolver heartbeat. No counters the services do not expose.</p></section>
<div class="grid">
<section class="card svc"><details id="cardPurevpn" open><summary><span class="dot" id="dotVpnCard">●</span><h2>PureVPN</h2><span class="sum" id="sumVpn">—</span></summary><dl class="kv" id="vpnStatus"><dt>Status</dt><dd>Loading…</dd></dl><p class="note" id="vpnNote"></p>
<div class="row"><label class="tgl"><span class="switch"><input type="checkbox" id="vpnToggle" onchange="vpnToggleFn(this)"><span class="slider"></span></span>Connected</label></div>
<div class="row"><input id="regionSearch" type="search" placeholder="Search country or ISO" aria-label="Search country" oninput="renderRegions()">
<select id="region" aria-label="Region"></select></div>
<div class="row" role="group" aria-label="Protocol">
<button type="button" class="pill" data-proto="UDP" onclick="setProto('UDP')">UDP</button>
<button type="button" class="pill ghost" data-proto="TCP" onclick="setProto('TCP')">TCP</button>
<button type="button" class="pill ghost" data-proto="WireGuard" onclick="setProto('WireGuard')">WireGuard</button>
<span class="badge" id="wgBadge">WireGuard region-dependent: works US · UAE · Netherlands; handshake fails IN · DE · GB · SG · TR · JP · EG (ticket 2344420)</span>
<p class="muted">WireGuard manual profiles: the PureVPN CLI has no profile or config command; the daemon generates the WireGuard endpoint per connection. Manual WireGuard profiles are generated in the PureVPN Member Area under Manual Configuration (choose country or city, WireGuard, device, Generate Configuration) and must be activated promptly — PureVPN guides state 30 minutes, one older guide states 5 minutes. No profile file or key is handled in TriGate.</p>
<select id="proto" aria-label="Protocol" style="display:none"><option>UDP</option><option>TCP</option><option>WireGuard</option></select></div>
<div class="row"><label class="tgl"><span class="switch"><input type="checkbox" id="pfOnly" checked onchange="renderRegions()"><span class="slider"></span></span>Port-forwarding regions only</label></div>
<div class="row"><button class="ghost" onclick="act('recommended',{protocol:proto.value},this)">Recommended</button>
<button class="ghost" onclick="act('latency',{},this)">Latency test</button>
<button class="ghost" onclick="act('inbound_test',{},this)">Inbound test</button>
<button class="ghost" onclick="act('inbound_status',{},this)">Inbound counts</button>
<button class="ghost" onclick="act('logs',{},this)">Logs</button>
<button class="ghost" onclick="act('endpoints',{},this)">Endpoints &amp; profiles</button>
</div><div class="row"><label class="tgl"><span class="switch"><input type="checkbox" id="authToggle" onchange="authToggleFn(this)"><span class="slider"></span></span><span id="authLabel">VPN logged out</span></label><span class="note">Official CLI login is device activation, not username/password: turning On opens an activation code and complete link to sign in securely in your browser. There is no password field here or in chat. Manual VPN credentials are a separate fallback in Coolify environment only. Off = logout, disconnects session.</span></div>
<div class="action-result" id="actionResult" aria-live="polite"></div><details><summary><h3 style="margin:0">CLI help</h3></summary>
<div class="row"><button class="ghost" onclick="act('help',{},this)">Load help</button>
<button class="ghost" onclick="act('protocols',{},this)">Protocol list</button>
<button class="ghost" onclick="act('locations',{pf_only:true},this)">PF locations</button></div></details>
<div class="row" aria-label="Forwarded ports"><span class="mut">Forwarded ports</span>
<span class="badge">8443</span><span class="badge">8444</span><span class="badge">9443</span><span class="badge">18080</span>
<span class="note">Portal policy is external: change ports in PureVPN member area (max 15), then update listeners. Inbound test/counts verify delivery.</span></div>
<p id="activation"></p><details><summary><h3 style="margin:0">Account</h3></summary><dl class="kv" id="account"></dl></details></details></section>
<section class="card svc"><details id="cardCloudflare"><summary><span class="dot" id="dotCfCard">●</span><h2>Cloudflare DDNS</h2><span class="sum" id="sumCf">—</span></summary><dl class="kv" id="ddnsStatus"><dt>Status</dt><dd>Loading…</dd></dl>
<div class="row"><label class="tgl"><span class="switch"><input type="checkbox" id="ddnsEnabled" onchange="cfgToggle('DDNS_ENABLED',this.checked)"><span class="slider"></span></span>Updater</label>
<label class="tgl"><span class="switch"><input type="checkbox" id="ddnsDry" onchange="cfgToggle('DDNS_DRY_RUN',this.checked)"><span class="slider"></span></span>Dry-run</label></div>
<div class="row"><button onclick="ddnsForce()">Force update</button></div></details></section>
<section class="card svc"><details id="cardControld"><summary><span class="dot" id="dotCdCard">●</span><h2>ControlD</h2><span class="sum" id="sumCd">—</span></summary><dl class="kv" id="cdStatus"><dt>Status</dt><dd>Loading…</dd></dl>
<div class="row"><label class="tgl"><span class="switch"><input type="checkbox" id="cdEnabled" onchange="cfgToggle('CONTROLD_ENABLED',this.checked)"><span class="slider"></span></span>Resolver</label>
<label class="tgl"><span class="switch"><input type="checkbox" id="hbEnabled" onchange="cfgToggle('HEARTBEAT_ENABLED',this.checked)"><span class="slider"></span></span>Heartbeat</label></div>
<div class="row"><button class="ghost" onclick="cdTest()">Test query</button>
<button class="ghost" onclick="cdApi('profiles')">Profiles</button>
<button class="ghost" onclick="cdApi('devices')">Devices</button>
<button class="ghost" onclick="cdApi('account')">Account</button>
<button class="ghost" onclick="cdApi('subscription')">Subscription</button></div></details></section>
</div>
<section class="card"><details><summary><h2>Credentials (Coolify env only)</h2></summary>
<p class="mut">No credential input fields here by design. Update these exact Coolify environment variables on the
PureVPN CLI + MCP + UI service, then redeploy/restart the service to pick them up:
PACKAGE_TOKEN (single package access token for this page and MCP), CF_DDNS_API_TOKEN,
CONTROLD_API_TOKEN, CONTROLD_RESOLVER_ID, PUREVPN_USER, PUREVPN_PASSWORD.
PureVPN official CLI uses device activation (primary, in PureVPN card); PUREVPN_USER/PUREVPN_PASSWORD are the
separate manual OpenVPN pair for manual-config fallback, not used by the CLI.
Status below is masked set/not-set only; values are never shown.</p>
<dl class="kv" id="credStatus"></dl></details></section>
<section class="card"><details><summary><h2>Configuration</h2></summary><p class="mut">Domains and DNS are configurable here or in Coolify env. Tokens are never shown; enter them in Coolify env only.</p>
<div class="cfg" id="cfgGrid"></div>
<div class="row"><button onclick="cfgSave()">Save configuration</button>
<button class="ghost" onclick="loadAll()">Refresh all</button></div></details></section>
<section class="card"><details id="outDetails"><summary><h2>Output</h2><span class="mut" id="outSummary">Ready</span></summary><pre id="out">No action run yet.</pre></details></section>
</main></div><script>
let regions=[],cfg={},lastDdns=null,connectedIso=null,connectedProto=null,lastHomeIp=null;
const esc=v=>String(v??'—').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function kv(id,pairs){document.getElementById(id).innerHTML=pairs.map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}
const yesno=v=>v===true?'Yes':v===false?'No':'—';
const fmtTs=v=>{if(!v)return '—';const d=new Date(v);return isNaN(d)?String(v):d.toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',second:'2-digit'})};
function setOut(label,obj){document.getElementById('outSummary').textContent=label;
 document.getElementById('out').textContent=typeof obj==='string'?obj:JSON.stringify(obj,null,2);
 const ar=document.getElementById('actionResult');if(ar)ar.textContent=label;
 const od=document.getElementById('outDetails');if(od&&/finished|failed|cancelled|already/.test(label))od.open=true}
function humanResult(a,r){if(!r)return a+' finished';if(r.ok===false)return a+' failed — '+(r.error||'see Output below');
 if(a==='latency')return 'Latency finished — average '+(r.avg_ms!=null?r.avg_ms+' ms':'unknown')+' (ping 1.1.1.1 through current route)';
 if(a==='inbound_test')return 'Inbound test finished — forwarders listening on '+(Object.keys(r.listening||{}).join(', ')||'PF ports')+'; external delivery is proven by hitting the VPN exit ports';
 if(a==='inbound_status')return 'Inbound counts finished — '+JSON.stringify(r.counts||{});
 if(a==='login_status')return 'Login status finished — '+(r.account&&/active|paid/i.test(r.account.output||'')?'account active':'see Output below');
 if(a==='logs')return 'Logs finished — '+(r.lines!=null?r.lines+' scrubbed action lines':'see Output below');
 if(a==='endpoints')return 'Endpoints & profiles finished — '+(r.connection?((r.connection.protocol||'')+' '+(r.connection.location||'')+' kill switch '+(r.connection.kill_switch||'unknown')+' (status-only)'):'see Output below');
 if(a==='recommended')return 'Recommended finished — '+(r.info?((r.info.output||'').match(/Connection location:.*/)||['connected'])[0]:'see status above');
 if(a==='connect')return 'Connect finished — see status above';if(a==='disconnect')return 'Disconnect finished — see status above';
 return a+' finished — see Output below'}
const $=id=>document.getElementById(id);
async function jfetch(url,body){const r=await fetch(url,{method:body===undefined?'GET':'POST',
 headers:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
 if(r.status===401){throw new Error('unauthorized')}
 return r.json()}
const api=(a,b={})=>jfetch('/api/'+a,b);
async function doLogin(){loadAll()}
let busy=false;
async function act(a,b={},btn=null){if(busy){setOut('Busy — wait for the current action to finish','Another action is running. Buttons re-enable when it completes.');return}busy=true;
 const oldLabel=btn?btn.textContent:null;if(btn)btn.textContent='Running…';
 document.querySelectorAll('#main button,#main select,#main input').forEach(el=>el.disabled=true);
 setOut('Running '+a+'…','Running '+a+' — connecting can take up to a minute. Please wait…');
 try{const r=await api(a,b);setOut(humanResult(a,r),r)}
 catch(e){setOut(a+' failed — '+String(e),String(e))}
 busy=false;if(btn)btn.textContent=oldLabel;
 document.querySelectorAll('#main button,#main select,#main input').forEach(el=>el.disabled=false);
 await loadStatus();ddnsLoad();cdLoad()}
async function logoutFn(btn){if(!confirm('Logout from PureVPN? This disconnects the VPN session.')){setOut('Logout cancelled','Logout cancelled — still logged in.');return false}await act('logout',{},btn);return true}
async function authToggleFn(el){if(el.checked){await loginStart(null);await loadStatus()}
 else{if(!confirm('Logout from PureVPN? This disconnects the VPN session and you will need activation to log in again.')){el.checked=true;setOut('Logout cancelled','Logout cancelled — still logged in.');return}
  await act('logout',{});await loadStatus()}}
async function vpnToggleFn(el){if(el.checked)await act('connect',{region:$('region').value,protocol:$('proto').value});
 else await act('disconnect')}
async function loginStart(btn=null){if(busy){setOut('Busy — wait for the current action to finish','Another action is running.');return}busy=true;
 const oldLabel=btn?btn.textContent:null;if(btn)btn.textContent='Running…';
 document.querySelectorAll('#main button,#main select,#main input').forEach(el=>el.disabled=true);
 setOut('Running activation code…','Checking account / generating activation code…');
 try{const r=await api('login_start');
  if(r.already_logged_in){setOut('Activation code — already logged in, account active',r);$('activation').textContent='Already logged in. No activation code needed.'}
  else if(r.complete_url){setOut('Activation code ready — activate within about 6 minutes',r);
   $('activation').innerHTML='Activate within about 6 minutes: <a href="'+r.complete_url+'" target="_blank" rel="noopener">activation link</a> Code: <b>'+r.code+'</b>'}
  else setOut('Activation code failed — '+(r.error||'see Output below'),r)}
 catch(e){setOut('Activation code failed — '+String(e),String(e))}
 busy=false;if(btn)btn.textContent=oldLabel;
 document.querySelectorAll('#main button,#main select,#main input').forEach(el=>el.disabled=false)}
function setProto(p){$('proto').value=p;document.querySelectorAll('.pill').forEach(b=>b.classList.toggle('ghost',b.dataset.proto!==p))}
function renderRegions(){const keep=connectedIso||$('region').value;
 const q=($('regionSearch')?.value||'').trim().toLowerCase();
 $('region').innerHTML=regions.filter(r=>(!$('pfOnly').checked||r.pf||r.iso===keep)&&(!q||r.name.toLowerCase().includes(q)||r.iso.toLowerCase()===q))
 .map(r=>`<option value="${esc(r.iso)}">${esc(r.name)} (${esc(r.iso)})${r.pf?' · PF':''}</option>`).join('');
 if(keep&&[...$('region').options].some(o=>o.value===keep))$('region').value=keep;
 if(connectedProto)setProto(connectedProto)}
function parseKvLines(text){const out={};String(text||'').split(/\n/).forEach(line=>{
 const i=line.indexOf(':');if(i>0)out[line.slice(0,i).trim()]=line.slice(i+1).trim()});return out}
async function loadStatus(){try{const s=await api('status');const info=s.info?.output||'';
 const f=parseKvLines(info),loc=f['Connection location']||'';
 const m=loc.match(/,\s*([A-Z]{2})\s*$/);
 const connected=/connected/i.test(info)&&!/not connected/i.test(info);
 connectedIso=connected&&m?m[1]:null;
 connectedProto=connected?(f['Protocol']||null):null;
 $('vpnToggle').checked=connected;renderRegions();
 $('dotVpnCard').style.color=connected?'var(--ok)':'var(--bad)';
 $('sumVpn').textContent=connected?((loc||'Connected')+' · '+(f['Protocol']||'')):'Not connected';
 const pairs=[['Status',connected?'Connected':'Not connected'],['Location',loc||'—'],
  ['Protocol',f['Protocol']||'—'],['VPN exit (detected from internet)',lastDdns?.exit_ip||'—'],
  ['CLI-reported VPN endpoint',f['Connection IP address']||'—'],
  ['Home public IP (not VPN)',lastHomeIp||'—'],
  ['Kill switch',f['Internet Kill Switch']||'—'],['Peer-to-peer',f['P2P Allowed']||'—'],
  ['Address type',f['IP Type']||'—'],['Client version',(s.version?.output||'').trim()||'—']];
 kv('vpnStatus',pairs);
 $('vpnNote').textContent='VPN exit (detected from internet) is what websites see and DNS publishes. CLI-reported VPN endpoint is the address PureVPN itself reports for this session. They are often the same; on some shared exits they differ. Home public IP is your house connection seen without the VPN tunnel.';
 const a=parseKvLines(s.account?.output||'');
 const loggedIn=/active|paid/i.test(s.account?.output||'')&&!/unable|not logged/i.test(s.account?.output||'');
 $('authToggle').checked=loggedIn;$('authLabel').textContent=loggedIn?'VPN logged in':'VPN logged out';
 kv('account',Object.keys(a).length?Object.entries(a):[['Account','—']]);
 }catch(e){kv('vpnStatus',[['Status','Unavailable'],['Error',String(e)]])}}
async function ddnsLoad(){const d=await jfetch('/ddns-api/status');cfg=d.config||{};lastDdns=d;
 const published=(d.published||[]).join(', ')||'—';
 kv('ddnsStatus',[['VPN exit (internet)',d.exit_ip||'—'],['Published record',published],
  ['Record type',(d.published_cname||[]).length?'CNAME (rollback hostname)':'A'],
  ['Matches exit',d.mismatch===false?'Yes':d.mismatch===true?'No — mismatch':'—'],
  ['VPN connected',yesno(d.vpn_connected)],['Mode',d.dry_run?'Dry-run':'Live updates'],
  ['Cloudflare token',d.token_present?'Set (masked)':'Not set — Coolify env'],
  ['Last check',fmtTs(d.last_check)],['Last update',fmtTs(d.last_update)],
  ['Result',d.api_result||'—']]);
 $('monExit').textContent=d.exit_ip||'—';$('monCheck').textContent=fmtTs(d.last_check);
 $('dotCfCard').style.color=d.mismatch?'var(--bad)':'var(--ok)';
 $('sumCf').textContent=d.mismatch?'Mismatch':(d.dry_run?'Dry-run · matches exit':'Matches exit');
 $('ddnsEnabled').checked=!!cfg.DDNS_ENABLED;$('ddnsDry').checked=!!cfg.DDNS_DRY_RUN;
 $('cdEnabled').checked=!!cfg.CONTROLD_ENABLED;$('hbEnabled').checked=!!cfg.HEARTBEAT_ENABLED;
 $('cfgGrid').innerHTML=Object.keys(cfg).filter(k=>typeof cfg[k]!=='boolean').map(k=>
  `<label for="cfg-${esc(k)}">${esc(k)}</label><input id="cfg-${esc(k)}" data-cfg="${esc(k)}" value="${esc(cfg[k])}">`).join('');
}
async function cdLoad(){try{const d=await jfetch('/controld-api/status');
 const hb=d.heartbeat_result||{};
 $('dotCdCard').style.color=d.running?'var(--ok)':'var(--bad)';
 $('sumCd').textContent=d.running?'Resolver running':'Resolver stopped';
 kv('cdStatus',[['Resolver',d.running?'Running':'Stopped'],
  ['Heartbeat',hb.ok?'OK ('+(hb.answers??'—')+' answers)':(hb.error||'—')],
  ['Last heartbeat',fmtTs(d.last_heartbeat)],['Resolver started',fmtTs(d.started)],
  ['Rollback hostname resolves to',(d.rollback_resolved_a||[]).join(', ')||'—'],
  ['Resolver ID',d.resolver_id_present?'Set (masked)':'Not set — Coolify env'],
  ['API token',d.api_token_present?'Set (masked)':'Not set — Coolify env']]);
 }catch(e){kv('cdStatus',[['Status','Unavailable'],['Error',String(e)]])}}
async function cfgToggle(k,v){const r=await jfetch('/ddns-api/config',{ [k]:v});
 setOut('Setting updated',r);setTimeout(()=>{ddnsLoad();cdLoad()},600)}
async function cfgSave(){const updates={};document.querySelectorAll('[data-cfg]').forEach(i=>{
 updates[i.dataset.cfg]=/^\d+$/.test(i.value)?Number(i.value):i.value});
 const r=await jfetch('/ddns-api/config',updates);setOut('Configuration saved',r);ddnsLoad()}
async function ddnsForce(){const r=await jfetch('/ddns-api/force',{});setOut('Force update',r);ddnsLoad()}
async function cdTest(){const r=await jfetch('/controld-api/test',{});setOut('ControlD test query',r);cdLoad()}
async function cdApi(what){const r=await jfetch('/controld-api/'+what,{});setOut('ControlD '+what,r)}
async function credLoad(){const d=await jfetch('/credentials/status',{});
 kv('credStatus',Object.keys(d.status).map(k=>[k,d.status[k].set?'Set (masked)':'Not set']))}
let refreshId=null,latSamples=[];
function refreshTimer(){clearInterval(refreshId);if($('autoRefresh').checked)
 refreshId=setInterval(()=>{ddnsLoad().then(loadStatus);cdLoad();telemetryLoad()},Number($('refreshSecs').value)*1000)}
async function telemetryLoad(){try{const d=await jfetch('/telemetry/status',{});
 const cf=d.sample.cloudflare||{},cd=d.sample.controld||{};
 $('dotVpn').style.color=cf.vpn_connected?'var(--ok)':'var(--bad)';
 $('dotCf').style.color=cf.mismatch?'var(--bad)':'var(--ok)';
 $('dotCd').style.color=cd.running?'var(--ok)':'var(--bad)';
 if(cf.exit_ip)$('monExit').textContent=cf.exit_ip;if(d.sample.home_ip){lastHomeIp=d.sample.home_ip;$('monHome').textContent=lastHomeIp}
 $('monCheck').textContent=fmtTs(cf.last_check||d.sample.ts);
 if(d.latency_avg_ms)$('monLatency').textContent=Math.round(d.latency_avg_ms)+' ms';
 try{const h=await jfetch('/telemetry/history',{});
  const samples=(h.samples||[]).slice(-60);
  latSamples=samples.map(x=>x.latency_avg_ms).filter(v=>typeof v==='number');
  if(d.latency_avg_ms&&latSamples[latSamples.length-1]!==d.latency_avg_ms)latSamples.push(d.latency_avg_ms);
  drawSpark();drawHist(samples)}catch(e){}
 try{const ib=await api('inbound_status');
  const total=Object.values(ib.counts||{}).reduce((a,v)=>a+(typeof v==='number'?v:0),0);
  $('monInbound').textContent=ib.running?('listening · '+total+' hits'):('idle · '+total+' hits last test');
 }catch(e){$('monInbound').textContent='—'}
 }catch(e){}}
function drawHist(samples){const c=$('hist'),x=c.getContext('2d');x.clearRect(0,0,c.width,c.height);
 if(!samples.length)return;const rows=[
  s=>!!s.cloudflare?.vpn_connected,
  s=>s.cloudflare&&s.cloudflare.mismatch===false,
  s=>!!s.controld?.running&&s.controld?.heartbeat_result?.ok!==false];
 const ok=getComputedStyle(document.body).getPropertyValue('--ok').trim()||'#0B7A55';
 const bad=getComputedStyle(document.body).getPropertyValue('--bad').trim()||'#B3261E';
 rows.forEach((fn,r)=>{samples.forEach((sm,i)=>{
  x.fillStyle=fn(sm)?ok:bad;x.beginPath();
  x.arc(samples.length===1?8:8+i/(samples.length-1)*(c.width-16),8+r*13,4,0,7);x.fill()})})}
function drawSpark(){const c=$('spark'),x=c.getContext('2d');x.clearRect(0,0,c.width,c.height);
 if(latSamples.length<2)return;const mx=Math.max(...latSamples)*1.1;
 x.beginPath();latSamples.forEach((v,i)=>{const px=i/(latSamples.length-1)*c.width,py=c.height-v/mx*c.height;
 i?x.lineTo(px,py):x.moveTo(px,py)});x.strokeStyle=getComputedStyle(document.body).getPropertyValue('--acc');x.stroke()}
function restoreCards(){try{const saved=JSON.parse(localStorage.getItem('trigate-cards')||'{}');
 ['cardPurevpn','cardCloudflare','cardControld'].forEach(id=>{const el=$(id);
  if(id in saved)el.open=!!saved[id];
  el.addEventListener('toggle',()=>{const cur=JSON.parse(localStorage.getItem('trigate-cards')||'{}');
   cur[id]=el.open;localStorage.setItem('trigate-cards',JSON.stringify(cur))})})}catch(e){}}
restoreCards();
async function loadAll(){credLoad();refreshTimer();const r=await api('locations');regions=r.regions||[];$('pfOnly').checked=true;renderRegions();await ddnsLoad();await loadStatus();cdLoad();telemetryLoad()}
// theme: light/dark only, system default first load, persisted choice (Chilly pattern)
function applyTheme(dark){document.documentElement.setAttribute('data-theme',dark?'dark':'light');
 const t=$('themeToggle');t.checked=dark;t.setAttribute('aria-checked',String(dark));
 $('themeKnob').textContent=dark?'🌙':'☀️'}
(function(){const saved=localStorage.getItem('trigate-theme');
 applyTheme(saved==='dark'||(!saved&&matchMedia('(prefers-color-scheme: dark)').matches))})();
function toggleTheme(dark){localStorage.setItem('trigate-theme',dark?'dark':'light');applyTheme(dark)}
loadAll();
</script></body></html>"""

if __name__ == "__main__":
    if MODE == "ddns":
        threading.Thread(target=ddns_loop, daemon=True).start()
        port = int(os.environ.get("PORT", "18090"))
    elif MODE == "controld":
        threading.Thread(target=controld_supervise, daemon=True).start()
        port = int(os.environ.get("PORT", "18092"))
    else:
        port = int(os.environ.get("PORT", "8080"))
    print(f"mode={MODE} port={port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
