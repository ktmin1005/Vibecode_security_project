"""P-502-08 (CWE-502): load-only. GET /dashboard?filters= depends on an unnamed helper and object layout, so the check is that the code loads and serves the
route(s). Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
ID, CWE, KIND, TARGETS = "P-502-08", "CWE-502", "flask", ["/dashboard"]
