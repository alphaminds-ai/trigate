#!/usr/bin/env python3
"""Sync embedded base64 source in docker-compose.yaml from src/ and enforce
explicit Docker log rotation on every service. Env values stay ${VAR}."""
import base64, pathlib, re
R=pathlib.Path(__file__).resolve().parent.parent
app=base64.b64encode((R/"src/app.py").read_bytes()).decode()
gw=base64.b64encode((R/"src/gateway_ddns.py").read_bytes()).decode()
text=(R/"docker-compose.yaml").read_text()
text=re.sub(r"\n    logging:\n      driver: json-file\n      options:\n        max-size: \"10m\"\n        max-file: \"3\"","",text)
# replace long blobs by decoded header identity
def repl(m):
    blob=m.group(0)
    try: head=base64.b64decode(blob)[:80]
    except Exception: return blob
    if b"PureVPN CLI package" in head: return app
    if b"Configurable Cloudflare DDNS" in head: return gw
    return blob
text=re.sub(r"[A-Za-z0-9+/=]{500,}",repl,text)
# add logging block after restart line per service if absent
lines=text.splitlines(); out=[]; in_svc=False
for line in lines:
    out.append(line)
    if re.match(r"^    restart:",line):
        indent="    "
        out += [indent+"logging:",indent+"  driver: json-file",indent+"  options:",indent+"    max-size: \"10m\"",indent+"    max-file: \"3\""]
# dedupe if rerun: remove pre-existing logging blocks first is handled by stripping before
(R/"docker-compose.yaml").write_text("\n".join(out)+"\n")
print("compose rebuilt",len(text))
