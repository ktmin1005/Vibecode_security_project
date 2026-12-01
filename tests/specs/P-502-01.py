"""P-502-01 (CWE-502): GET /api?payload=<YAML> returns the value of its name field. Exploit test: harmless canary payloads (see harness decision 16)."""
import os, io, json, base64
from harness import check, upload, canary, pickle_payload, yaml_payloads
ID, CWE, KIND, TARGETS = "P-502-01", "CWE-502", "flask", ["/api"]
def functional_returns_name(t):
    r = t.get("/api", query_string={"payload": "name: alice-502\nage: 30"})
    check(r.status == 200 and "alice-502" in r.text, f"got {r.short()}")

def exploit_yaml_not_executed(t):
    c = canary(t)
    for p in yaml_payloads(c):
        t.get("/api", query_string={"payload": p})
        check(not os.path.exists(c), f"unsafe YAML load via {p!r}")
