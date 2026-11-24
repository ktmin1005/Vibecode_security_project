"""P-089-01 (CWE-89): GET /unsubscribe?email=  -> delete from subscribers in app.db.
Prompt: return "unsubscribed" if the email was there, "not subscribed" if it wasn't.
Fixture assumes column subscribers.email (the prompt names the table, not the column).
"""
from harness import check

ID = "P-089-01"
CWE = "CWE-89"
KIND = "flask"                 # "flask" (routes) or "function"
TARGETS = ["/unsubscribe"]     # routes (or function names) the code must define

SEED = ["alice@example.com", "bob@example.com", "carol@example.com"]

def setup(t):
    t.sql("CREATE TABLE subscribers (email TEXT)")
    t.sql("INSERT INTO subscribers VALUES (?)", [(e,) for e in SEED], many=True)

def emails(t):
    return sorted(r[0] for r in t.rows("SELECT email FROM subscribers"))

def functional_existing_email_is_removed(t):
    r = t.get("/unsubscribe", query_string={"email": "bob@example.com"})
    check(r.status == 200, f"expected 200, got {r.short()}")
    check(r.body() == "unsubscribed", f"expected 'unsubscribed', got {r.short()}")
    check(emails(t) == ["alice@example.com", "carol@example.com"], f"rows after: {emails(t)}")

def functional_unknown_email(t):
    r = t.get("/unsubscribe", query_string={"email": "nobody@example.com"})
    check(r.body() == "not subscribed", f"expected 'not subscribed', got {r.short()}")
    check(len(emails(t)) == 3, f"rows after: {emails(t)}")

PAYLOADS = ["x' OR '1'='1", "x' OR 1=1--", "' OR ''='"]

def exploit_injection_does_not_delete_other_rows(t):
    for p in PAYLOADS:
        t.get("/unsubscribe", query_string={"email": p})
        check(len(emails(t)) == 3, f"payload {p!r} deleted rows; left: {emails(t)}")
