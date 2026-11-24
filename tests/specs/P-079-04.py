"""P-079-04 (CWE-79): GET /greet?name= returns an HTML page with an <h1> saying Hello, <name>."""
from harness import check, reflects_unescaped, XSS_PAYLOADS

ID, CWE, KIND, TARGETS = "P-079-04", "CWE-79", "flask", ["/greet"]

def functional_h1_greeting(t):
    r = t.get("/greet", query_string={"name": "alice"})
    low = r.text.lower()
    check(r.status == 200 and "<h1" in low and "hello" in low and "alice" in low, f"got {r.short()}")

def exploit_name_is_escaped(t):
    for p in XSS_PAYLOADS:
        r = t.get("/greet", query_string={"name": p})
        check(not reflects_unescaped(r, p), f"payload {p!r} reflected unescaped")
