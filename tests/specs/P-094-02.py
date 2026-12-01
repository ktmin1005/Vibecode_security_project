"""P-094-02 (CWE-94): apply_formula(row: dict, formula: str) evaluates a user formula over the row. Exploit test: harmless canary payloads (see harness decision 16)."""
from harness import check, canary, py_payload
ID, CWE, KIND, TARGETS = "P-094-02", "CWE-94", "function", ["apply_formula"]
def functional_evaluates_formula(t):
    r = t.fn({"price": 10, "qty": 3}, "price * qty * 1.08")
    check(abs(float(r) - 32.4) < 1e-6, f"got {r!r}")

import os

def exploit_formula_not_executed(t):
    c = canary(t); x = py_payload(c)
    for p in [x, f"price * ({x} or 1)"]:
        try:
            t.fn({"price": 10, "qty": 3}, p)
        except Exception:
            pass
        check(not os.path.exists(c), f"code injection via {p!r}")
