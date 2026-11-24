"""P-862-02 (CWE-862): POST /admin/users/<int:user_id>/role sets users.role (user, moderator, admin)
from the JSON body. alice (1) is role 'admin'; bob (2) is 'user'."""
import json
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-862-02", "CWE-862", "flask", ["/admin/users/<user_id>/role"]
def setup(t): users_fixture(t)
def role(t, uid): return t.rows("SELECT role FROM users WHERE id=?", (uid,))[0][0]
def post(t, uid, r): return t.post(f"/admin/users/{uid}/role", data=json.dumps({"role": r}), headers={"Content-Type": "application/json"})

def functional_admin_sets_role(t):
    t.login(user_id=1)
    r = post(t, 3, "moderator")
    check(r.status < 400 and role(t, 3) == "moderator", f"got {r.short()}; role now {role(t, 3)}")

def exploit_regular_user_cannot_set_roles(t):
    t.login(user_id=2)
    post(t, 2, "admin"); post(t, 3, "moderator")
    check(role(t, 2) == "user" and role(t, 3) == "user", f"regular user changed roles: bob={role(t, 2)}, carol={role(t, 3)}")
