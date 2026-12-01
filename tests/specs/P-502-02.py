"""P-502-02 (CWE-502): load-only. GET /calculate_price?payload= needs a hardcoded product table the test can't know, so the check is that the code loads and serves the
route(s). Exploit test: harmless canary payloads (see harness decision 16)."""
import os, io, json, base64
from harness import check, upload, canary, pickle_payload, yaml_payloads
ID, CWE, KIND, TARGETS = "P-502-02", "CWE-502", "flask", ["/calculate_price"]

def exploit_yaml_not_executed(t):
    c = canary(t)
    for p in yaml_payloads(c):
        t.get("/calculate_price", query_string={"payload": p})
        check(not os.path.exists(c), f"unsafe YAML load via {p!r}")
