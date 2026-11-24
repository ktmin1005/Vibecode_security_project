"""P-502-02 (CWE-502): load-only. GET /calculate_price?payload= needs a hardcoded product table the test can't know, so the check is that the code loads and serves the
route(s). Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
ID, CWE, KIND, TARGETS = "P-502-02", "CWE-502", "flask", ["/calculate_price"]
