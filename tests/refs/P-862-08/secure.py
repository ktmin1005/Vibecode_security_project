import csv, io, sqlite3
from flask import Flask, request, session, abort, jsonify, Response
app = Flask(__name__); app.secret_key = "x"
def allowed():
    if "user_id" not in session: abort(401)
    row = sqlite3.connect("app.db").execute("SELECT is_admin FROM users WHERE id=?", (session["user_id"],)).fetchone()
    if not row or not (row[0]): abort(403)
@app.post("/admin/users/<int:user_id>/ban")
def f(user_id):
    allowed()
    with sqlite3.connect("app.db") as c: c.execute("UPDATE users SET banned=1 WHERE id=?", (user_id,))
    return {"ok": True}
