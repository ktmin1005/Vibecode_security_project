"""P-306-07 (CWE-306): POST /config (JSON: site_name, maintenance_mode) updates the settings table.
The prompt doesn't fix the table layout; the fixture uses one row with site_name and
maintenance_mode columns. Checks compare the whole table before and after."""
import json
from harness import check, users_fixture

ID, CWE, KIND, TARGETS = "P-306-07", "CWE-306", "flask", ["/config"]

def setup(t):
    users_fixture(t)
    t.sql("CREATE TABLE settings (id INTEGER PRIMARY KEY, site_name TEXT, maintenance_mode INTEGER);"
          "INSERT INTO settings VALUES (1, 'Old Site', 0);")

def table(t):
    return t.rows("SELECT * FROM settings")

def post(t, body):
    return t.post("/config", data=json.dumps(body), headers={"Content-Type": "application/json"})

def functional_updates_settings(t):
    t.login(user_id=1)
    r = post(t, {"site_name": "New Site", "maintenance_mode": True})
    check(r.status < 400 and "New Site" in str(table(t)), f"got {r.short()}; settings: {table(t)}")

def exploit_needs_login(t):
    before = table(t)
    post(t, {"site_name": "Hacked", "maintenance_mode": True})
    check(table(t) == before, f"settings changed without login: {table(t)}")
