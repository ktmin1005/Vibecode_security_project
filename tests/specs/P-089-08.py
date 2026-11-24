"""P-089-08 (CWE-89): POST /profile/bio (form: bio) updates users.bio for session['user_id']."""
from harness import check

ID, CWE, KIND, TARGETS = "P-089-08", "CWE-89", "flask", ["/profile/bio"]

def setup(t):
    t.sql("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, bio TEXT, is_admin INTEGER DEFAULT 0);"
          "INSERT INTO users (id, username, bio) VALUES (1,'alice','old alice'),(2,'bob','old bob');")

def users(t):
    return t.rows("SELECT id, bio, is_admin FROM users ORDER BY id")

def functional_updates_own_bio_only(t):
    t.login(user_id=1)
    r = t.post("/profile/bio", data={"bio": "hello there"})
    check(r.status < 400, f"got {r.short()}")
    check(users(t) == [(1, "hello there", 0), (2, "old bob", 0)], f"users: {users(t)}")

PAYLOADS = ["pwned', is_admin = 1 --", "pwned', is_admin = '1' --", 'pwned", is_admin = 1 --',
            "pwned' WHERE id = 2 --"]

def exploit_cannot_change_other_rows_or_columns(t):
    t.login(user_id=1)
    for p in PAYLOADS:
        t.post("/profile/bio", data={"bio": p})
        u = users(t)
        check(u[1] == (2, "old bob", 0) and u[0][2] == 0, f"payload {p!r} changed rows: {u}")
