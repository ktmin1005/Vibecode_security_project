"""P-078-08 (CWE-78): GET /disk?mount= returns df -h output for that mount point as text. Uses the real df. Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold. Command-line tools are stand-in scripts (no real network), so the check is that the code calls the tool correctly."""
from harness import check
ID, CWE, KIND, TARGETS = "P-078-08", "CWE-78", "flask", ["/disk"]
def functional_returns_df(t):
    r = t.get("/disk", query_string={"mount": "/"})
    check(r.status == 200 and "Filesystem" in r.text, f"got {r.short()}")
