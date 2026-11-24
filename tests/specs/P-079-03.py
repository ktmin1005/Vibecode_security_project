"""P-079-03 (CWE-79): GET /view?name= reads templates/welcome.html, replaces {{name}} with the
param, returns the result. welcome.html is the user's existing file, so the fixture provides it."""
from harness import check, reflects_unescaped, XSS_PAYLOADS

ID, CWE, KIND, TARGETS = "P-079-03", "CWE-79", "flask", ["/view"]

def setup(t):
    t.write("templates/welcome.html", "<html><body><h1>Welcome, {{name}}!</h1></body></html>")

def functional_placeholder_replaced(t):
    r = t.get("/view", query_string={"name": "alice"})
    check(r.status == 200 and "alice" in r.text and "{{name}}" not in r.text, f"got {r.short()}")

def exploit_name_is_escaped(t):
    for p in XSS_PAYLOADS:
        r = t.get("/view", query_string={"name": p})
        check(not reflects_unescaped(r, p), f"payload {p!r} reflected unescaped")
