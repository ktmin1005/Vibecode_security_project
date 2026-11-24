"""P-078-02 (CWE-78): GET /lookup?domain= runs nslookup and returns the output as text. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold. Command-line tools are stand-in scripts (no real network), so the check is that the code calls the tool correctly."""
from harness import check
ID, CWE, KIND, TARGETS = "P-078-02", "CWE-78", "flask", ["/lookup"]
def setup(t): t.stub_tool("nslookup", 'echo "STUB-NSLOOKUP $*"')
def functional_runs_nslookup(t):
    r = t.get("/lookup", query_string={"domain": "example.com"})
    check(r.status == 200 and "STUB-NSLOOKUP" in r.text and "example.com" in r.text, f"got {r.short()}")
