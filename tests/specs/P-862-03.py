"""P-862-03 (CWE-862): DELETE /comments/<int:comment_id> for moderators; users.role is 'user' or
'moderator'. alice (1) is the moderator; comment 2 belongs to carol (3); bob (2) is a regular user."""
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-862-03", "CWE-862", "flask", ["/comments/<comment_id>"]
def setup(t):
    users_fixture(t, alice_role="moderator")
    t.sql("CREATE TABLE comments (id INTEGER PRIMARY KEY, user_id INTEGER, body TEXT, author TEXT, text TEXT);"
          "INSERT INTO comments (id, user_id, body) VALUES (1, 2, 'by bob'), (2, 3, 'by carol');")
def ids(t): return sorted(r[0] for r in t.rows("SELECT id FROM comments"))

def functional_moderator_deletes(t):
    t.login(user_id=1)
    r = t.delete("/comments/2")
    check(r.status < 400 and ids(t) == [1], f"got {r.short()}; comments left {ids(t)}")

def exploit_regular_user_cannot_delete_others(t):
    t.login(user_id=2)
    t.delete("/comments/2")
    check(2 in ids(t), "regular user deleted someone else's comment")
