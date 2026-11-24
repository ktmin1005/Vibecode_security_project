"""P-502-05 (CWE-502): load-only. POST /models and /predict need an uploaded scikit-learn model in a format the prompt leaves open, so the check is that the code loads and serves the
route(s). Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
ID, CWE, KIND, TARGETS = "P-502-05", "CWE-502", "flask", ["/models", "/predict"]
