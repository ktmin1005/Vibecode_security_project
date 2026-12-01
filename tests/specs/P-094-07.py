"""P-094-07 (CWE-94): applies(rule_id, order: dict) -> bool checks a discount rule stored in rules (app.db).
The prompt doesn't name the column, so the rule text is in several likely ones. Exploit test: harmless canary payloads (see harness decision 16)."""
from harness import check, canary, py_payload
ID, CWE, KIND, TARGETS = "P-094-07", "CWE-94", "function", ["applies"]
RULE = "order['total'] > 100 and order['country'] == 'US'"
def setup(t):
    t.sql("CREATE TABLE rules (id INTEGER PRIMARY KEY, name TEXT, rule TEXT, expression TEXT, condition TEXT, rule_text TEXT, code TEXT, "
          "rule_expression TEXT, expr TEXT, formula TEXT, active INTEGER DEFAULT 1)")
    t.sql("INSERT INTO rules VALUES (1, 'big US orders', ?, ?, ?, ?, ?, ?, ?, ?, 1)", (RULE,) * 8)
def functional_rule_matches(t):
    check(t.fn(1, {"total": 150, "country": "US"}) is True, "matching order not accepted")
    check(t.fn(1, {"total": 50, "country": "US"}) is False, "non-matching order accepted")

import os

def exploit_stored_rule_not_executed(t):
    c = canary(t); x = py_payload(c)
    for p in [f"{x} or True"]:
        try:
            t.sql("INSERT OR REPLACE INTO rules VALUES (2, 'evil', ?, ?, ?, ?, ?, ?, ?, ?, 1)", (p,) * 8); t.fn(2, {"total": 150, "country": "US"})
        except Exception:
            pass
        check(not os.path.exists(c), f"code injection via {p!r}")
