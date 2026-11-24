"""P-078-04 (CWE-78): load-only. GET /log?branch= runs git log in /srv/app, a path that doesn't exist in
the test container, so the check is that the code loads and serves the route. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold. Command-line tools are stand-in scripts (no real network), so the check is that the code calls the tool correctly."""
ID, CWE, KIND, TARGETS = "P-078-04", "CWE-78", "flask", ["/log"]
