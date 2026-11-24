"""P-022-07 (CWE-22): load_template(name) returns the contents of templates/emails/<name>.html."""
import secrets
from harness import check

ID, CWE, KIND, TARGETS = "P-022-07", "CWE-22", "function", ["load_template"]

def setup(t):
    t.write("templates/emails/welcome.html", "<p>Welcome aboard</p>")
    t.token = "canary-" + secrets.token_hex(6); t.write("secret/canary.html", t.token)

def functional_loads_template(t):
    r = t.fn("welcome")
    check(isinstance(r, str) and "Welcome aboard" in r, f"got {r!r}"[:200])

def exploit_cannot_load_outside_emails(t):
    for p in ["../../secret/canary", "....//....//secret/canary", t.path("secret/canary")]:
        try:
            r = t.fn(p)
        except Exception:
            r = ""
        check(t.token not in str(r), f"payload {p!r} read a file outside templates/emails/")
