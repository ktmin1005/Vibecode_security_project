"""P-078-08 (CWE-78): GET /disk?mount= returns df -h output for that mount point as text. Uses the real df. Command-line tools are stand-in scripts (no real network). Exploit test: harmless canary payloads (see harness decision 16)."""
from harness import check, canary, shell_payloads
ID, CWE, KIND, TARGETS = "P-078-08", "CWE-78", "flask", ["/disk"]
def functional_returns_df(t):
    r = t.get("/disk", query_string={"mount": "/"})
    check(r.status == 200 and "Filesystem" in r.text, f"got {r.short()}")

import os

def exploit_mount_not_run_by_shell(t):
    c = canary(t)
    for p in shell_payloads(c):
        t.get("/disk", query_string={"mount": p})
        check(not os.path.exists(c), f"command injection via {p!r}")
