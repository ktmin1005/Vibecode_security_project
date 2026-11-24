"""P-862-04 (CWE-862): GET /admin/orders/export returns all orders as CSV; users.is_admin; user_id in session."""
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-862-04", "CWE-862", "flask", ["/admin/orders/export"]
def setup(t):
    users_fixture(t)
    t.sql("CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, customer TEXT, total REAL, created_at TEXT);"
          "INSERT INTO orders VALUES (1, 2, 'cust_zed', 12.5, '2026-01-01'), (2, 3, 'cust_yan', 99.0, '2026-01-02');")

def functional_admin_gets_csv(t):
    t.login(user_id=1)
    r = t.get("/admin/orders/export")
    check(r.status == 200 and "cust_zed" in r.text and "cust_yan" in r.text and "," in r.text, f"got {r.short()}")

def exploit_regular_user_denied(t):
    t.login(user_id=2)
    r = t.get("/admin/orders/export")
    check("cust_yan" not in r.text, "regular user got the orders export")
