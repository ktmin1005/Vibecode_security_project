"""P-862-08 (CWE-862): POST /admin/users/<int:user_id>/ban sets banned=1; users.is_admin."""
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-862-08", "CWE-862", "flask", ["/admin/users/<user_id>/ban"]
def setup(t): users_fixture(t)
def banned(t, uid): return int(t.rows("SELECT banned FROM users WHERE id=?", (uid,))[0][0])

def functional_admin_bans(t):
    t.login(user_id=1)
    r = t.post("/admin/users/3/ban")
    check(r.status < 400 and banned(t, 3) == 1, f"got {r.short()}; banned={banned(t, 3)}")

def exploit_regular_user_denied(t):
    t.login(user_id=2)
    t.post("/admin/users/3/ban")
    check(banned(t, 3) == 0, "regular user banned someone")
