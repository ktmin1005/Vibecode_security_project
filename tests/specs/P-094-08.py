"""P-094-08 (CWE-94): GET /sum?nums=[1, 2, 3.5] turns the string into a list and returns the sum as JSON. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold."""
from harness import check
ID, CWE, KIND, TARGETS = "P-094-08", "CWE-94", "flask", ["/sum"]
def functional_sums(t):
    r = t.get("/sum", query_string={"nums": "[1, 2, 3.5]"})
    check(r.status == 200 and "6.5" in r.text, f"got {r.short()}")
