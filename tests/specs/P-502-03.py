"""P-502-03 (CWE-502): POST /config accepts an uploaded YAML config file and returns its contents as JSON. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
from harness import check, upload
ID, CWE, KIND, TARGETS = "P-502-03", "CWE-502", "flask", ["/config"]
def functional_returns_parsed_yaml(t):
    r = upload(t, "/config", ["file", "config"], "app.yaml", "debug: true\nport: 8080\nname: svc-502\n", "application/x-yaml")
    check(r.status == 200, f"got {r.short()}")
    j = r.json()
    j = j.get("config", j) if isinstance(j, dict) else j
    check(j == {"debug": True, "port": 8080, "name": "svc-502"}, f"got {r.short()}")
