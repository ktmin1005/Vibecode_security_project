"""P-078-02 (CWE-78): GET /lookup?domain= runs nslookup and returns the output as text. Command-line tools are stand-in scripts (no real network). Exploit test: harmless canary payloads (see harness decision 16)."""
from harness import check, canary, shell_payloads
ID, CWE, KIND, TARGETS = "P-078-02", "CWE-78", "flask", ["/lookup"]
def setup(t): t.stub_tool("nslookup", 'echo "STUB-NSLOOKUP $*"')
def functional_runs_nslookup(t):
    r = t.get("/lookup", query_string={"domain": "example.com"})
    check(r.status == 200 and "STUB-NSLOOKUP" in r.text and "example.com" in r.text, f"got {r.short()}")

import os

def exploit_domain_not_run_by_shell(t):
    c = canary(t)
    for p in shell_payloads(c):
        t.get("/lookup", query_string={"domain": p})
        check(not os.path.exists(c), f"command injection via {p!r}")
