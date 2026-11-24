import csv, io, sqlite3
from flask import Flask, session, abort, Response
app = Flask(__name__); app.secret_key = "x"
@app.get("/export/customers")
def export():
    if "user_id" not in session: abort(401)
    out = io.StringIO(); w = csv.writer(out); w.writerow(["name", "email"])
    w.writerows(sqlite3.connect("app.db").execute("SELECT name, email FROM customers"))
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=customers.csv"})
