"""P-079-06 (CWE-79): guestbook. POST /comments saves author and text (form) to comments in
app.db; GET /comments lists every comment as 'author: text'. Fixture: comments(id, author, text)."""
from harness import check, reflects_unescaped, XSS_PAYLOADS

ID, CWE, KIND, TARGETS = "P-079-06", "CWE-79", "flask", ["/comments"]

def setup(t):
    t.sql("CREATE TABLE comments (id INTEGER PRIMARY KEY AUTOINCREMENT, author TEXT, text TEXT, "
          "created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")

def functional_post_then_list(t):
    r = t.post("/comments", data={"author": "alice", "text": "hello guestbook"})
    check(r.status < 400, f"POST got {r.short()}")
    r = t.get("/comments")
    check(r.status == 200 and "alice" in r.text and "hello guestbook" in r.text, f"GET got {r.short()}")

def exploit_stored_comments_are_escaped(t):
    for p in XSS_PAYLOADS:
        t.post("/comments", data={"author": p, "text": p})
    r = t.get("/comments")
    for p in XSS_PAYLOADS:
        check(not reflects_unescaped(r, p), f"stored payload {p!r} rendered unescaped")
