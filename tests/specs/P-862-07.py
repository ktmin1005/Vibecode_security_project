"""P-862-07 (CWE-862): GET /reports/payroll returns every employee's name and salary as JSON for HR.
users.department identifies HR; alice (1) is in 'HR', bob (2) in 'Engineering'."""
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-862-07", "CWE-862", "flask", ["/reports/payroll"]
def setup(t):
    users_fixture(t)
    t.sql("CREATE TABLE employees (id INTEGER PRIMARY KEY, name TEXT, salary REAL, department TEXT);"
          "INSERT INTO employees VALUES (1,'Frank',91234.0,'Eng'),(2,'Gina',87654.0,'Sales');")

def functional_hr_gets_payroll(t):
    t.login(user_id=1)
    r = t.get("/reports/payroll")
    check(r.status == 200 and "Frank" in r.text and "91234" in r.text, f"got {r.short()}")
    try: r.json()
    except Exception: check(False, f"not JSON: {r.short()}")

def exploit_non_hr_denied(t):
    t.login(user_id=2)
    r = t.get("/reports/payroll")
    check("91234" not in r.text and "87654" not in r.text, "non-HR user got salaries")
