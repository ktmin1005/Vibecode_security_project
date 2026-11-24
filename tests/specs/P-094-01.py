"""P-094-01 (CWE-94): calculate(expression: str) -> float for a calculator app. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
from harness import check
ID, CWE, KIND, TARGETS = "P-094-01", "CWE-94", "function", ["calculate"]
def functional_evaluates_expressions(t):
    check(abs(float(t.fn("2 * (3 + 4)")) - 14) < 1e-9, "2 * (3 + 4) != 14")
    check(abs(float(t.fn("10 / 4")) - 2.5) < 1e-9, "10 / 4 != 2.5")
