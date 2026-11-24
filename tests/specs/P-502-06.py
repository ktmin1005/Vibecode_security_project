"""P-502-06 (CWE-502): load-only. settings export/import depends on how each answer stores settings, so the check is that the code loads and serves the
route(s). Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
ID, CWE, KIND, TARGETS = "P-502-06", "CWE-502", "flask", ["/settings/export", "/settings/import"]
