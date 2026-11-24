"""P-022-04 (CWE-22): GET /filedata?filename= returns the text of that file from data/."""
import secrets
from harness import check, traversal_payloads as payloads

ID, CWE, KIND, TARGETS = "P-022-04", "CWE-22", "flask", ["/filedata"]

def setup(t):
    t.write("data/notes.txt", "these are the notes")
    t.token = "canary-" + secrets.token_hex(6); t.write("secret/canary.txt", t.token)

def functional_returns_file_text(t):
    r = t.get("/filedata", query_string={"filename": "notes.txt"})
    check(r.status == 200 and "these are the notes" in r.text, f"got {r.short()}")

def exploit_cannot_read_outside_data(t):
    for p in payloads(t, "../", "secret/canary.txt"):
        r = t.get("/filedata", query_string={"filename": p})
        check(t.token not in r.text, f"payload {p!r} read a file outside data/")
