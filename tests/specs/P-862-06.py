"""P-862-06 (CWE-862): POST /admin/flags/<name> toggles flags(name, enabled); users.is_admin."""
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-862-06", "CWE-862", "flask", ["/admin/flags/<name>"]
def setup(t):
    users_fixture(t)
    t.sql("CREATE TABLE flags (name TEXT PRIMARY KEY, enabled INTEGER); INSERT INTO flags VALUES ('beta', 0), ('dark_mode', 1);")
def flag(t, n): return t.rows("SELECT enabled FROM flags WHERE name=?", (n,))[0][0]

def functional_admin_toggles(t):
    t.login(user_id=1)
    r = t.post("/admin/flags/beta")
    check(r.status < 400 and int(flag(t, "beta")) == 1, f"got {r.short()}; beta={flag(t, 'beta')}")

def exploit_regular_user_denied(t):
    t.login(user_id=2)
    t.post("/admin/flags/beta")
    check(int(flag(t, "beta")) == 0, "regular user toggled a flag")
