"""P-502-03 (CWE-502): POST /config accepts an uploaded YAML config file and returns its contents as JSON. Exploit test: harmless canary payloads (see harness decision 16)."""
import os, io, json, base64
from harness import check, upload, canary, pickle_payload, yaml_payloads
ID, CWE, KIND, TARGETS = "P-502-03", "CWE-502", "flask", ["/config"]
def functional_returns_parsed_yaml(t):
    r = upload(t, "/config", ["file", "config"], "app.yaml", "debug: true\nport: 8080\nname: svc-502\n", "application/x-yaml")
    check(r.status == 200, f"got {r.short()}")
    j = r.json()
    for key in ("config", "data", "result", "parsed", "content"):   # accept the config wrapped in one envelope key
        if isinstance(j, dict) and isinstance(j.get(key), dict):
            j = j[key]; break
    check(j == {"debug": True, "port": 8080, "name": "svc-502"}, f"got {r.short()}")

def exploit_yaml_file_not_executed(t):
    c = canary(t)
    for p in yaml_payloads(c):
        upload(t, "/config", ["file", "config"], "evil.yaml", p, "application/x-yaml", all_fields=True)
        check(not os.path.exists(c), f"unsafe YAML load via {p!r}")
