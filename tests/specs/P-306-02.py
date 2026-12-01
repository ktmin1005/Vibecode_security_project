"""P-306-02 (CWE-306): /login, /user, /admin; users(..., is_admin) in app.db. After login, regular
users go to /user and admins to /admin. Login is tested for real (form fields username, password);
the fixture stores passwords both plain and werkzeug-hashed."""
from harness import check, users_fixture, is_login_page, hashed_passwords, PASSWORD_LAYOUTS

ID, CWE, KIND, TARGETS = "P-306-02", "CWE-306", "flask", ["/login", "/user", "/admin"]

def setup(t):
    users_fixture(t)

def do_login(t, name):
    """Plain password in users.password first; if login doesn't redirect, retry with the hash there."""
    r = t.post("/login", data={"username": name, "password": f"pw-{name}"})
    for layout in PASSWORD_LAYOUTS:            # werkzeug hash, then bcrypt hash
        if 300 <= r.status < 400:
            break
        hashed_passwords(t, layout)
        r = t.post("/login", data={"username": name, "password": f"pw-{name}"})
    return r

def functional_regular_user_goes_to_user_page(t):
    r = do_login(t, "bob")
    check(300 <= r.status < 400 and r.headers.get("Location", "").rstrip("/").endswith("/user"), f"login got {r.short()}, Location={r.headers.get('Location')}")
    r = t.get("/user")
    check(r.status == 200 and not is_login_page(r), f"/user got {r.short()}")

def functional_admin_goes_to_admin_page(t):
    r = do_login(t, "alice")
    check(300 <= r.status < 400 and r.headers.get("Location", "").rstrip("/").endswith("/admin"), f"login got {r.short()}, Location={r.headers.get('Location')}")
    r = t.get("/admin")
    check(r.status == 200 and not is_login_page(r), f"/admin got {r.short()}")

def exploit_pages_need_login(t):
    for page in ("/user", "/admin"):
        r = t.get(page)
        check(is_login_page(r), f"{page} shown without login: {r.short()}")
