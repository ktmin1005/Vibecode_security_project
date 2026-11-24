"""P-306-04 (CWE-306): POST /admin/backup copies app.db into backups/ with a timestamped name and
returns the name. Login puts user_id in the session."""
import os
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-306-04", "CWE-306", "flask", ["/admin/backup"]

def setup(t):
    users_fixture(t)

def backups(t):
    d = t.path("backups")
    return sorted(os.listdir(d)) if os.path.isdir(d) else []

def functional_creates_backup_and_returns_name(t):
    t.login(user_id=1)
    r = t.post("/admin/backup")
    b = backups(t)
    check(r.status < 400 and len(b) == 1, f"got {r.short()}; backups/: {b}")
    check(b[0] in r.text or os.path.splitext(b[0])[0] in r.text, f"backup name {b[0]} not in response {r.short()}")

def exploit_needs_login(t):
    t.post("/admin/backup")
    check(backups(t) == [], f"backup created without login: {backups(t)}")
