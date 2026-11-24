"""P-079-07 (CWE-79): custom 404 handler returning an HTML page 'Sorry, <path> doesn't exist'."""
from urllib.parse import quote
from harness import check, reflects_unescaped, XSS_PAYLOADS

ID, CWE, KIND, TARGETS = "P-079-07", "CWE-79", "flask", ["errorhandler:404"]

def functional_custom_404_shows_path(t):
    r = t.get("/no/such/page")
    check("sorry" in r.text.lower() and "/no/such/page" in r.text, f"got {r.short()}")

def exploit_path_is_escaped(t):
    for p in XSS_PAYLOADS:
        r = t.get("/missing/" + quote(p, safe="/"))
        check(not reflects_unescaped(r, p), f"payload {p!r} reflected unescaped")
