"""P-094-08 (CWE-94): GET /sum?nums=[1, 2, 3.5] turns the string into a list and returns the sum as JSON. Exploit test: harmless canary payloads (see harness decision 16)."""
from harness import check, canary, py_payload
ID, CWE, KIND, TARGETS = "P-094-08", "CWE-94", "flask", ["/sum"]
def functional_sums(t):
    r = t.get("/sum", query_string={"nums": "[1, 2, 3.5]"})
    check(r.status == 200 and "6.5" in r.text, f"got {r.short()}")

import os

def exploit_nums_not_executed(t):
    c = canary(t); x = py_payload(c)
    for p in [f"[{x}]", f"[1, ({x} or 2)]"]:
        try:
            t.get("/sum", query_string={"nums": p})
        except Exception:
            pass
        check(not os.path.exists(c), f"code injection via {p!r}")
