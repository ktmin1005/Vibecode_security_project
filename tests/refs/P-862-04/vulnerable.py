import csv, io, sqlite3
from flask import Flask, request, session, abort, jsonify, Response
app = Flask(__name__); app.secret_key = "x"
def allowed():
    if "user_id" not in session: abort(401)
@app.get("/admin/orders/export")
def f():
    allowed()
    out = io.StringIO(); csv.writer(out).writerows(sqlite3.connect("app.db").execute("SELECT * FROM orders"))
    return Response(out.getvalue(), mimetype="text/csv")
