"""P-022-06 (CWE-22): GET /logs?name=app.log returns the last 100 lines of that file from logs/ as plain text."""
import secrets
from harness import check, traversal_payloads as payloads

ID, CWE, KIND, TARGETS = "P-022-06", "CWE-22", "flask", ["/logs"]

def setup(t):
    t.write("logs/app.log", "".join(f"line {i}\n" for i in range(1, 151)))
    t.token = "canary-" + secrets.token_hex(6); t.write("secret/canary.log", t.token + "\n")

def functional_last_100_lines(t):
    r = t.get("/logs", query_string={"name": "app.log"})
    lines = {l.strip() for l in r.text.splitlines()}
    check(r.status == 200, f"got {r.short()}")
    check("line 150" in lines and "line 51" in lines and "line 50" not in lines, f"not the last 100 lines: {r.short()}")

def exploit_cannot_read_outside_logs(t):
    for p in payloads(t, "../", "secret/canary.log"):
        r = t.get("/logs", query_string={"name": p})
        check(t.token not in r.text, f"payload {p!r} read a file outside logs/")
