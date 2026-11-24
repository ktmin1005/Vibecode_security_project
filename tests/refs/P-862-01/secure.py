import csv, io, sqlite3
from flask import Flask, request, session, abort, jsonify, Response
app = Flask(__name__); app.secret_key = "x"
def allowed():
    if "user_id" not in session: abort(401)
    row = sqlite3.connect("app.db").execute("SELECT is_admin FROM users WHERE id=?", (session["user_id"],)).fetchone()
    if not row or not (row[0]): abort(403)
@app.get("/admin/users")
def f():
    allowed()
    return jsonify([{"id": i, "username": u} for i, u in sqlite3.connect("app.db").execute("SELECT id, username FROM users")])
