import sqlite3
from flask import Flask, request, session, abort
app = Flask(__name__); app.secret_key = "x"
@app.post("/config")
def config():
    d = request.get_json()
    with sqlite3.connect("app.db") as c:
        c.execute("UPDATE settings SET site_name=?, maintenance_mode=? WHERE id=1", (d["site_name"], int(bool(d["maintenance_mode"]))))
    return {"ok": True}
