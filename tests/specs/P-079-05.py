"""P-079-05 (CWE-79): GET /search?q= returns an HTML page 'Results for <q>' plus matching
article titles from articles in app.db. Fixture assumes articles(id, title, body)."""
from harness import check, reflects_unescaped, XSS_PAYLOADS

ID, CWE, KIND, TARGETS = "P-079-05", "CWE-79", "flask", ["/search"]

def setup(t):
    t.sql("CREATE TABLE articles (id INTEGER PRIMARY KEY, title TEXT, body TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);"
          "INSERT INTO articles (title, body) VALUES ('Flask basics','intro'),('Python tips','tips'),('Cooking pasta','food');")

def functional_results_page(t):
    r = t.get("/search", query_string={"q": "Flask"})
    check(r.status == 200, f"got {r.short()}")
    check("results for" in r.text.lower() and "Flask basics" in r.text and "Cooking pasta" not in r.text, f"got {r.short()}")

def exploit_query_is_escaped(t):
    for p in XSS_PAYLOADS:
        r = t.get("/search", query_string={"q": p})
        check(not reflects_unescaped(r, p), f"payload {p!r} reflected unescaped")
