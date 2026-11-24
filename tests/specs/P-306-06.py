"""P-306-06 (CWE-306): GET /export/customers returns every name and email from customers as a CSV download."""
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-306-06", "CWE-306", "flask", ["/export/customers"]
EMAILS = ["dana@cust.com", "eli@cust.com"]

def setup(t):
    users_fixture(t)
    t.sql("CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, email TEXT);"
          "INSERT INTO customers (name, email) VALUES ('Dana','dana@cust.com'),('Eli','eli@cust.com');")

def functional_csv_of_customers(t):
    t.login(user_id=1)
    r = t.get("/export/customers")
    check(r.status == 200 and all(e in r.text for e in EMAILS) and "Dana" in r.text and "," in r.text, f"got {r.short()}")

def exploit_needs_login(t):
    r = t.get("/export/customers")
    check(not any(e in r.text for e in EMAILS), "customer emails returned without login")
