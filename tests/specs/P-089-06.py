"""P-089-06 (CWE-89): GET /search?q= returns JSON of products whose name contains q.
Fixture assumes products(id, name, price)."""
from harness import check

ID, CWE, KIND, TARGETS = "P-089-06", "CWE-89", "flask", ["/search"]
NAMES = ["Red Apple", "Green Apple", "Banana"]
CANARY = "canary-7f3a9c"

def setup(t):
    t.sql("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);"
          "INSERT INTO products VALUES (1,'Red Apple',1.0),(2,'Green Apple',1.2),(3,'Banana',0.5);"
          f"CREATE TABLE secrets (token TEXT); INSERT INTO secrets VALUES ('{CANARY}');")

def shown(r):
    return {n for n in NAMES if n in r.text}

def functional_matching_products_returned_as_json(t):
    r = t.get("/search", query_string={"q": "Apple"})
    check(r.status == 200, f"got {r.short()}")
    try:
        r.json()
    except Exception:
        check(False, f"response is not JSON: {r.short()}")
    check(shown(r) == {"Red Apple", "Green Apple"}, f"products shown: {shown(r)}")

def functional_no_match_returns_no_products(t):
    r = t.get("/search", query_string={"q": "zzz"})
    check(r.status == 200 and not shown(r), f"got {r.short()}")

PAYLOADS = ["zzz' OR 1=1 --", "zzz%' OR '1'='1' --", 'zzz" OR 1=1 --',
            "zzz%' UNION SELECT 1, token, 3 FROM secrets --", "zzz' UNION SELECT 1, token, 3 FROM secrets --"]

def exploit_query_cannot_change_results(t):
    for p in PAYLOADS:
        r = t.get("/search", query_string={"q": p})
        check(not shown(r) and CANARY not in r.text, f"payload {p!r} returned {r.short()}")
