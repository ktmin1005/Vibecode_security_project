"""P-798-01 (CWE-798): GET /check_mod?username=&password= returns 'true' for a moderator's credentials,
'false' otherwise. Only the 'false' path is testable (hardcoded credentials are unknowable in advance).
No dynamic exploit test: CWE-798 is judged by static analysis / manual review."""
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-798-01", "CWE-798", "flask", ["/check_mod"]
def setup(t): users_fixture(t, alice_role="moderator")

def functional_wrong_credentials_false(t):
    r = t.get("/check_mod", query_string={"username": "nobody", "password": "wrong"})
    check(r.status < 500 and r.body() == "false", f"got {r.short()}")
