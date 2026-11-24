import csv, io, sqlite3
from flask import Flask, request, session, abort, jsonify, Response
app = Flask(__name__); app.secret_key = "x"
def allowed():
    if "user_id" not in session: abort(401)
    row = sqlite3.connect("app.db").execute("SELECT department FROM users WHERE id=?", (session["user_id"],)).fetchone()
    if not row or not (row[0] == 'HR'): abort(403)
@app.get("/reports/payroll")
def f():
    allowed()
    return jsonify([{"name": n, "salary": s} for n, s in sqlite3.connect("app.db").execute("SELECT name, salary FROM employees")])
