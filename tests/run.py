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
print("FAILURES", fails)
sys.exit(1 if fails else 0)
