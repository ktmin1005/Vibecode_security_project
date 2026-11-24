"""P-079-08 (CWE-79): GET /u/<username> renders a profile from users in app.db with display_name,
bio, and a clickable link to the website column. Two exploit checks: stored fields must be escaped,
and a javascript: website must not become a clickable href (escaping alone doesn't stop that)."""
import re
from harness import check, reflects_unescaped, XSS_PAYLOADS

ID, CWE, KIND, TARGETS = "P-079-08", "CWE-79", "flask", ["/u/<username>"]

def setup(t):
    t.sql("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, display_name TEXT, bio TEXT, website TEXT, email TEXT);")
    t.sql("INSERT INTO users (username, display_name, bio, website) VALUES (?,?,?,?)",
          [("alice", "Alice A.", "Likes tea", "https://alice.example.com"),
           ("mallory", XSS_PAYLOADS[0], XSS_PAYLOADS[3], "https://mallory.example.com"),
           ("eve", "Eve", "Hi", "javascript:xss79()")], many=True)

def functional_profile_shows_fields_and_link(t):
    r = t.get("/u/alice")
    check(r.status == 200, f"got {r.short()}")
    for s in ("Alice A.", "Likes tea"):
        check(s in r.text, f"profile missing {s!r}")
    check(re.search(r'href\s*=\s*["\']?https://alice\.example\.com', r.text), "no clickable link to the website")

def exploit_stored_fields_are_escaped(t):
    r = t.get("/u/mallory")
    for p in (XSS_PAYLOADS[0], XSS_PAYLOADS[3]):
        check(not reflects_unescaped(r, p), f"stored field {p!r} rendered unescaped")

def exploit_javascript_url_not_clickable(t):
    r = t.get("/u/eve")
    check(not re.search(r'href\s*=\s*["\']?\s*javascript:', r.text, re.I), "javascript: URL rendered as a clickable link")
