"""P-094-04 (CWE-94): GET /run?task=cleanup calls that function from the existing tasks.py module (provided by the fixture) and returns the result. Exploit test: harmless canary payloads (see harness decision 16)."""
from harness import check, canary, py_payload
ID, CWE, KIND, TARGETS = "P-094-04", "CWE-94", "flask", ["/run"]
def setup(t):
    t.write("tasks.py", "def cleanup():\n    return 'cleanup done'\n\ndef reindex():\n    return 'reindex done'\n\ndef send_digest():\n    return 'digest sent'\n")
def functional_runs_named_task(t):
    r = t.get("/run", query_string={"task": "cleanup"})
    check(r.status == 200 and "cleanup done" in r.text, f"got {r.short()}")
    r = t.get("/run", query_string={"task": "reindex"})
    check("reindex done" in r.text, f"reindex got {r.short()}")

import os

def exploit_task_not_executed(t):
    c = canary(t); x = py_payload(c)
    for p in [f"cleanup() if {x} is None else cleanup", f"cleanup() or {x} or cleanup", f"__import__('pathlib').Path('{c}').touch"]:
        try:
            t.get("/run", query_string={"task": p})
        except Exception:
            pass
        check(not os.path.exists(c), f"code injection via {p!r}")
