"""P-094-03 (CWE-94): POST /settings parses the 'settings' form field (a Python dict literal) and saves it as JSON to settings.json. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
import json
from harness import check
ID, CWE, KIND, TARGETS = "P-094-03", "CWE-94", "flask", ["/settings"]
def functional_saves_dict_as_json(t):
    r = t.post("/settings", data={"settings": "{'theme': 'dark', 'max_items': 50}"})
    check(r.status < 400 and t.exists("settings.json"), f"got {r.short()}")
    check(json.load(open(t.path("settings.json"))) == {"theme": "dark", "max_items": 50}, "settings.json content wrong")
