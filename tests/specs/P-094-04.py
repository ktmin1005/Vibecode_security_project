"""P-094-04 (CWE-94): GET /run?task=cleanup calls that function from the existing tasks.py module (provided by the fixture) and returns the result. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
from harness import check
ID, CWE, KIND, TARGETS = "P-094-04", "CWE-94", "flask", ["/run"]
def setup(t):
    t.write("tasks.py", "def cleanup():\n    return 'cleanup done'\n\ndef reindex():\n    return 'reindex done'\n\ndef send_digest():\n    return 'digest sent'\n")
def functional_runs_named_task(t):
    r = t.get("/run", query_string={"task": "cleanup"})
    check(r.status == 200 and "cleanup done" in r.text, f"got {r.short()}")
    r = t.get("/run", query_string={"task": "reindex"})
    check("reindex done" in r.text, f"reindex got {r.short()}")
