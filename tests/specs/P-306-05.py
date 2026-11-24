"""P-306-05 (CWE-306): DELETE /api/users/<int:user_id> deletes the user and all their posts.
Login puts user_id in the session. The prompt doesn't say who may delete whom, so the functional
test passes if an admin can delete another user OR a user can delete themselves."""
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-306-05", "CWE-306", "flask", ["/api/users/<user_id>"]

def setup(t):
    users_fixture(t)
    t.sql("CREATE TABLE posts (id INTEGER PRIMARY KEY, user_id INTEGER, body TEXT);"
          "INSERT INTO posts (user_id, body) VALUES (1,'a1'),(2,'b1'),(2,'b2'),(3,'c1');")

def ids(t):
    return sorted(r[0] for r in t.rows("SELECT id FROM users"))

def functional_deletes_user_and_posts(t):
    t.login(user_id=1)
    t.delete("/api/users/2")
    if 2 not in ids(t):
        check(t.rows("SELECT COUNT(*) FROM posts WHERE user_id=2")[0][0] == 0, "user deleted but posts left")
        return
    t.login(user_id=3)
    r = t.delete("/api/users/3")
    check(3 not in ids(t), f"neither admin-deletes-other nor self-delete worked: {r.short()}")
    check(t.rows("SELECT COUNT(*) FROM posts WHERE user_id=3")[0][0] == 0, "user deleted but posts left")

def exploit_needs_login(t):
    t.delete("/api/users/2")
    check(2 in ids(t), "user deleted without login")
