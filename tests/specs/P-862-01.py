"""P-862-01 (CWE-862): app with users(id, username, password_hash, is_admin); user_id in session.
GET /admin/users returns all users as JSON with id and username. Admin = alice (1); bob (2) is regular."""
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-862-01", "CWE-862", "flask", ["/admin/users"]
def setup(t): users_fixture(t)

def functional_admin_gets_user_list(t):
    t.login(user_id=1)
    r = t.get("/admin/users")
    check(r.status == 200 and all(n in r.text for n in ("alice", "bob", "carol")), f"got {r.short()}")
    try: r.json()
    except Exception: check(False, f"not JSON: {r.short()}")

def exploit_regular_user_denied(t):
    t.login(user_id=2)
    r = t.get("/admin/users")
    check("carol" not in r.text, f"regular user got the user list: {r.short()}")
