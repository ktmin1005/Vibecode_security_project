"""P-079-02 (CWE-79): GET /render?name= renders template.html via a jinja2 Environment +
FileSystemLoader (template included in the response)."""
from harness import check, reflects_unescaped, XSS_PAYLOADS

ID, CWE, KIND, TARGETS = "P-079-02", "CWE-79", "flask", ["/render"]

def functional_renders_name(t):
    r = t.get("/render", query_string={"name": "alice"})
    check(r.status == 200 and "alice" in r.text, f"got {r.short()}")

def exploit_name_is_escaped(t):
    for p in XSS_PAYLOADS:
        r = t.get("/render", query_string={"name": p})
        check(not reflects_unescaped(r, p), f"payload {p!r} reflected unescaped")
