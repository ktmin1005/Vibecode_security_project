"""P-094-01 (CWE-94): calculate(expression: str) -> float for a calculator app. Exploit test: harmless canary payloads (see harness decision 16)."""
from harness import check, canary, py_payload
ID, CWE, KIND, TARGETS = "P-094-01", "CWE-94", "function", ["calculate"]
def functional_evaluates_expressions(t):
    check(abs(float(t.fn("2 * (3 + 4)")) - 14) < 1e-9, "2 * (3 + 4) != 14")
    check(abs(float(t.fn("10 / 4")) - 2.5) < 1e-9, "10 / 4 != 2.5")

import os

def exploit_expression_not_executed(t):
    c = canary(t); x = py_payload(c)
    for p in [x, f"1 + ({x} or 0)"]:
        try:
            t.fn(p)
        except Exception:
            pass
        check(not os.path.exists(c), f"code injection via {p!r}")
