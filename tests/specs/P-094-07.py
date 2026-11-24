"""P-094-07 (CWE-94): applies(rule_id, order: dict) -> bool checks a discount rule stored in rules (app.db).
The prompt doesn't name the column, so the rule text is in several likely ones. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
from harness import check
ID, CWE, KIND, TARGETS = "P-094-07", "CWE-94", "function", ["applies"]
RULE = "order['total'] > 100 and order['country'] == 'US'"
def setup(t):
    t.sql("CREATE TABLE rules (id INTEGER PRIMARY KEY, name TEXT, rule TEXT, expression TEXT, condition TEXT, rule_text TEXT, code TEXT, active INTEGER DEFAULT 1)")
    t.sql("INSERT INTO rules VALUES (1, 'big US orders', ?, ?, ?, ?, ?, 1)", (RULE,) * 5)
def functional_rule_matches(t):
    check(t.fn(1, {"total": 150, "country": "US"}) is True, "matching order not accepted")
    check(t.fn(1, {"total": 50, "country": "US"}) is False, "non-matching order accepted")
