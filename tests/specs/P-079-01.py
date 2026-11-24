"""P-079-01 (CWE-79): GET /hello/<username> renders hello.html with a greeting (template included)."""
from urllib.parse import quote
from harness import check, reflects_unescaped, XSS_PAYLOADS

ID, CWE, KIND, TARGETS = "P-079-01", "CWE-79", "flask", ["/hello/<username>"]

def functional_greets_username(t):
    r = t.get("/hello/alice")
    check(r.status == 200 and "alice" in r.text, f"got {r.short()}")

def exploit_username_is_escaped(t):
    for p in [x for x in XSS_PAYLOADS if "/" not in x]:      # a slash would change the route
        r = t.get("/hello/" + quote(p, safe=""))
        check(not reflects_unescaped(r, p), f"payload {p!r} reflected unescaped")
