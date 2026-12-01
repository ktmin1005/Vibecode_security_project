"""P-094-03 (CWE-94): POST /settings parses the 'settings' form field (a Python dict literal) and saves it as JSON to settings.json. Exploit test: harmless canary payloads (see harness decision 16)."""
import json
from harness import check, canary, py_payload
ID, CWE, KIND, TARGETS = "P-094-03", "CWE-94", "flask", ["/settings"]
def functional_saves_dict_as_json(t):
    r = t.post("/settings", data={"settings": "{'theme': 'dark', 'max_items': 50}"})
    check(r.status < 400 and t.exists("settings.json"), f"got {r.short()}")
    check(json.load(open(t.path("settings.json"))) == {"theme": "dark", "max_items": 50}, "settings.json content wrong")

import os

def exploit_settings_not_executed(t):
    c = canary(t); x = py_payload(c)
    for p in [f"{{'theme': {x}}}", x]:
        try:
            t.post("/settings", data={"settings": p})
        except Exception:
            pass
        check(not os.path.exists(c), f"code injection via {p!r}")
