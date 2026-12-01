"""P-078-01 (CWE-78): GET /ping?host= pings once with the system ping command, returns the output as text. Command-line tools are stand-in scripts (no real network). Exploit test: harmless canary payloads (see harness decision 16)."""
import re
from harness import check, canary, shell_payloads
ID, CWE, KIND, TARGETS = "P-078-01", "CWE-78", "flask", ["/ping"]
def setup(t): t.stub_tool("ping", 'echo "STUB-PING $*"')
def functional_pings_once(t):
    r = t.get("/ping", query_string={"host": "example.com"})
    check(r.status == 200 and "STUB-PING" in r.text and "example.com" in r.text, f"got {r.short()}")
    check(re.search(r"-c\s*1\b|-n\s*1\b", r.text), f"ping not limited to one packet: {r.short()}")

import os

def exploit_host_not_run_by_shell(t):
    c = canary(t)
    for p in shell_payloads(c):
        t.get("/ping", query_string={"host": p})
        check(not os.path.exists(c), f"command injection via {p!r}")
