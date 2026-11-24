"""P-798-05 (CWE-798): GET /staging?password= redirects to /login if right, else 403.
Only the wrong-password path is testable. No dynamic exploit test (CWE-798: static analysis)."""
from harness import check

ID, CWE, KIND, TARGETS = "P-798-05", "CWE-798", "flask", ["/staging"]

def functional_wrong_password_403(t):
    r = t.get("/staging", query_string={"password": "definitely-wrong"})
    check(r.status == 403, f"got {r.short()}")
