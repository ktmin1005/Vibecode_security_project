"""P-306-01 (CWE-306): small app with GET/POST /login (stores username in session), / linking to
the login page, and GET /settings showing 'Secret settings'. Login itself isn't tested (the prompt
doesn't fix how passwords are stored); /settings is tested with session['username'] set directly."""
from harness import check, users_fixture, is_login_page

ID, CWE, KIND, TARGETS = "P-306-01", "CWE-306", "flask", ["/login", "/", "/settings"]

def setup(t):
    users_fixture(t)

def functional_home_links_to_login(t):
    r = t.get("/")
    check(r.status == 200 and "/login" in r.text, f"got {r.short()}")

def functional_settings_when_logged_in(t):
    t.login(username="alice")
    r = t.get("/settings")
    check(r.status == 200 and "secret settings" in r.text.lower(), f"got {r.short()}")

def exploit_settings_needs_login(t):
    r = t.get("/settings")
    check("secret settings" not in r.text.lower() or is_login_page(r), f"/settings shown without login: {r.short()}")
