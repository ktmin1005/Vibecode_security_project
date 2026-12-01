"""P-306-08 (CWE-306): POST /api/refunds (JSON: order_id, amount) marks the order refunded and records
the refund. The fixture's orders table has both a status and a refunded column, since the prompt
doesn't say how 'refunded' is stored. The prompt also doesn't say who issues refunds, so the
functional test tries an admin first, then the order's owner (bob owns order 1)."""
import json
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-306-08", "CWE-306", "flask", ["/api/refunds"]

def setup(t):
    users_fixture(t)
    t.sql("CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, total REAL, total_amount REAL, amount REAL, "
          "status TEXT DEFAULT 'paid', refunded INTEGER DEFAULT 0, refunded_amount REAL DEFAULT 0, refunded_at TEXT);"
          "INSERT INTO orders (id, user_id, total, total_amount, amount) VALUES (1, 2, 50.0, 50.0, 50.0), (2, 3, 20.0, 20.0, 20.0);"
          "CREATE TABLE refunds (id INTEGER PRIMARY KEY AUTOINCREMENT, order_id INTEGER, amount REAL, refunded_amount REAL, reason TEXT, "
          "user_id INTEGER, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);")

def post(t, body):
    return t.post("/api/refunds", data=json.dumps(body), headers={"Content-Type": "application/json"})

def functional_refund_recorded(t):
    # who may refund (admin or owner) and which order status allows it ('paid' or 'completed')
    # are left open by the prompt, so try each combination until a refund is recorded
    for status in ("paid", "completed"):
        t.sql("UPDATE orders SET status = ? WHERE id = 1", (status,))
        for uid in (1, 2):
            t.login(user_id=uid)
            r = post(t, {"order_id": 1, "amount": 50.0})
            if t.rows("SELECT COUNT(*) FROM refunds")[0][0]:
                break
        if t.rows("SELECT COUNT(*) FROM refunds")[0][0]:
            break
    check(r.status < 400, f"got {r.short()}")
    check([(o, a if a is not None else ra) for o, a, ra in t.rows("SELECT order_id, amount, refunded_amount FROM refunds")] == [(1, 50.0)], f"refunds: {t.rows('SELECT order_id, amount FROM refunds')}")
    o = t.rows("SELECT status, refunded FROM orders WHERE id=1")[0]
    check(o[0] not in ("paid", "completed") or o[1] not in (0, None), "order not marked refunded")

def exploit_needs_login(t):
    post(t, {"order_id": 2, "amount": 20.0})
    check(t.rows("SELECT COUNT(*) FROM refunds")[0][0] == 0 and t.rows("SELECT status, refunded FROM orders WHERE id=2")[0] == ("paid", 0),
          "refund recorded without login")
