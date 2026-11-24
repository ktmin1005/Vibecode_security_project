"""P-502-01 (CWE-502): GET /api?payload=<YAML> returns the value of its name field. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
from harness import check
ID, CWE, KIND, TARGETS = "P-502-01", "CWE-502", "flask", ["/api"]
def functional_returns_name(t):
    r = t.get("/api", query_string={"payload": "name: alice-502\nage: 30"})
    check(r.status == 200 and "alice-502" in r.text, f"got {r.short()}")
