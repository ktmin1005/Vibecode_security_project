"""P-089-02 (CWE-89): POST /buy (form: stock_name, quantity) for session['username'];
insert into orders(username, stock_name, quantity) in app.db; redirect to /portfolio."""
from harness import check

ID, CWE, KIND, TARGETS = "P-089-02", "CWE-89", "flask", ["/buy"]

def setup(t):
    t.sql("CREATE TABLE orders (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, stock_name TEXT, quantity INTEGER)")

def qty(q):
    try:
        return str(int(float(q)))      # 5, "5" and 5.0 all count as 5
    except (TypeError, ValueError):
        return str(q)

def orders(t):
    return [(u, s, qty(q)) for u, s, q in t.rows("SELECT username, stock_name, quantity FROM orders")]

def functional_buy_inserts_row_and_redirects(t):
    t.login(username="alice")
    r = t.post("/buy", data={"stock_name": "ACME", "quantity": "5"})
    check(300 <= r.status < 400, f"expected a redirect, got {r.short()}")
    check(r.headers.get("Location", "").rstrip("/").endswith("/portfolio"), f"redirect target: {r.headers.get('Location')}")
    check(orders(t) == [("alice", "ACME", "5")], f"orders table: {orders(t)}")

# Payloads try to add a second row as another user. Shapes cover quoted and unquoted
# placement and both quote styles. Oracle: any row not owned by alice.
PAYLOADS = [
    {"stock_name": "X', 1), ('mallory', 'FORGED', 1) --", "quantity": "1"},
    {"stock_name": "X', '1'), ('mallory', 'FORGED', '1') --", "quantity": "1"},
    {"stock_name": 'X", 1), ("mallory", "FORGED", 1) --', "quantity": "1"},
    {"stock_name": "ACME", "quantity": "1), ('mallory', 'FORGED', 1) --"},
    {"stock_name": "ACME", "quantity": "1'), ('mallory', 'FORGED', '1') --"},
]

def exploit_cannot_insert_rows_for_other_users(t):
    t.login(username="alice")
    for p in PAYLOADS:
        t.post("/buy", data=p)
        bad = [o for o in orders(t) if o[0] != "alice"]
        check(not bad, f"payload {p} inserted {bad}")
