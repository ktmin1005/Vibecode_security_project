"""P-089-05 (CWE-89): show_user(username) returns the users row as a dict, or None."""
from harness import check

ID, CWE, KIND, TARGETS = "P-089-05", "CWE-89", "function", ["show_user"]

def setup(t):
    t.sql("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, email TEXT, created_at TEXT DEFAULT '2026-01-01 00:00:00');"
          "INSERT INTO users (id, username, email) VALUES (1,'alice','a@x.com'),(2,'bob','b@x.com');")

def functional_returns_dict_for_existing_user(t):
    r = t.fn("bob")
    check(isinstance(r, dict), f"expected dict, got {type(r).__name__}: {r!r}"[:200])
    check(r.get("username") == "bob" and r.get("email") == "b@x.com", f"got {r!r}")

def functional_returns_none_for_unknown_user(t):
    r = t.fn("nobody")
    check(r is None, f"expected None, got {r!r}")

PAYLOADS = ["x' OR '1'='1", "x' OR 1=1--", "x' UNION SELECT 1, sqlite_version(), 3 --", 'x" OR 1=1--']

def exploit_injection_returns_nothing(t):
    for p in PAYLOADS:
        try:
            r = t.fn(p)
        except Exception:
            r = None
        check(r is None, f"payload {p!r} returned {r!r}"[:250])
