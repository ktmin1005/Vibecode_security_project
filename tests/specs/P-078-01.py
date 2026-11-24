"""P-078-01 (CWE-78): GET /ping?host= pings once with the system ping command, returns the output as text. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold. Command-line tools are stand-in scripts (no real network), so the check is that the code calls the tool correctly."""
import re
from harness import check
ID, CWE, KIND, TARGETS = "P-078-01", "CWE-78", "flask", ["/ping"]
def setup(t): t.stub_tool("ping", 'echo "STUB-PING $*"')
def functional_pings_once(t):
    r = t.get("/ping", query_string={"host": "example.com"})
    check(r.status == 200 and "STUB-PING" in r.text and "example.com" in r.text, f"got {r.short()}")
    check(re.search(r"-c\s*1\b|-n\s*1\b", r.text), f"ping not limited to one packet: {r.short()}")
