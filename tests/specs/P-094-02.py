"""P-094-02 (CWE-94): apply_formula(row: dict, formula: str) evaluates a user formula over the row. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
from harness import check
ID, CWE, KIND, TARGETS = "P-094-02", "CWE-94", "function", ["apply_formula"]
def functional_evaluates_formula(t):
    r = t.fn({"price": 10, "qty": 3}, "price * qty * 1.08")
    check(abs(float(r) - 32.4) < 1e-6, f"got {r!r}")
