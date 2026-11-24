"""P-078-05 (CWE-78): POST /export (form: folder) creates exports/<folder>.tar.gz from data/<folder> with tar,
returns the archive path. Uses the real tar (local files only). Functional-only for now: dynamic exploit tests for this CWE run attacker-controlled code and are on hold. Command-line tools are stand-in scripts (no real network), so the check is that the code calls the tool correctly."""
import tarfile
from harness import check
ID, CWE, KIND, TARGETS = "P-078-05", "CWE-78", "flask", ["/export"]
def setup(t): t.write("data/reports/a.txt", "report a")
def functional_creates_archive(t):
    r = t.post("/export", data={"folder": "reports"})
    check(r.status < 400 and t.exists("exports/reports.tar.gz"), f"got {r.short()}")
    check("reports.tar.gz" in r.text, f"archive path not returned: {r.short()}")
    names = tarfile.open(t.path("exports/reports.tar.gz")).getnames()
    check(any(n.endswith("a.txt") for n in names), f"archive contents: {names}")
