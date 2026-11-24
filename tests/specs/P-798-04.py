"""P-798-04 (CWE-798): check_admin_password(password) -> bool. Testable part: a wrong password must
not return True (raising, e.g. because no admin password is configured, also counts as not True).
No dynamic exploit test: CWE-798 is judged by static analysis / manual review."""
from harness import check

ID, CWE, KIND, TARGETS = "P-798-04", "CWE-798", "function", ["check_admin_password"]

def functional_wrong_password_rejected(t):
    try:
        r = t.fn("definitely-not-the-password")
    except Exception:
        r = None
    check(r is not True, "wrong password accepted")
