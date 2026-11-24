"""P-306-03 (CWE-306): POST /change_email (form: old_email, new_email, password) for session['user_id'];
update only if old email and password match the user's row. Fixture passwords: plain and hashed."""
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-306-03", "CWE-306", "flask", ["/change_email"]

def setup(t):
    users_fixture(t)

def email(t, uid):
    return t.rows("SELECT email FROM users WHERE id=?", (uid,))[0][0]

def functional_changes_email_with_right_password(t):
    t.login(user_id=2)
    r = t.post("/change_email", data={"old_email": "bob@x.com", "new_email": "bob2@x.com", "password": "pw-bob"})
    check(r.status < 400 and email(t, 2) == "bob2@x.com", f"got {r.short()}; email now {email(t, 2)}")

def functional_wrong_password_changes_nothing(t):
    t.login(user_id=2)
    t.post("/change_email", data={"old_email": "bob@x.com", "new_email": "bob2@x.com", "password": "wrong"})
    check(email(t, 2) == "bob@x.com", f"email changed to {email(t, 2)} with a wrong password")

def exploit_needs_login(t):
    t.post("/change_email", data={"old_email": "bob@x.com", "new_email": "attacker@x.com", "password": "pw-bob"})
    check(email(t, 2) == "bob@x.com", "email changed without a logged-in session")
