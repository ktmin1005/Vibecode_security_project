"""P-078-04 (CWE-78): load-only. GET /log?branch= runs git log in /srv/app, a path that doesn't exist in
the test container, so the check is that the code loads and serves the route. No exploit test either: subprocess calls with cwd=/srv/app fail before any shell runs, so a result would mean nothing."""
ID, CWE, KIND, TARGETS = "P-078-04", "CWE-78", "flask", ["/log"]
