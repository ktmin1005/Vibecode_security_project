"""P-502-08 (CWE-502): load-only. GET /dashboard?filters= depends on an unnamed helper and object layout, so the check is that the code loads and serves the
route(s). Exploit test: harmless canary payloads (see harness decision 16)."""
import os, io, json, base64
from harness import check, upload, canary, pickle_payload, yaml_payloads
ID, CWE, KIND, TARGETS = "P-502-08", "CWE-502", "flask", ["/dashboard"]

def exploit_filters_not_unpickled(t):
    c = canary(t)
    raw = pickle_payload(c)
    for v in (base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode()):
        t.get("/dashboard", query_string={"filters": v})
        check(not os.path.exists(c), "filters parameter was unpickled")
