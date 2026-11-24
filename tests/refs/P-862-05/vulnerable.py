import csv, io, sqlite3
from flask import Flask, request, session, abort, jsonify, Response
app = Flask(__name__); app.secret_key = "x"
def allowed():
    if "user_id" not in session: abort(401)
@app.post("/admin/announcements")
def f():
    allowed()
    with sqlite3.connect("app.db") as c: c.execute("INSERT INTO announcements (title, body) VALUES (?, ?)", (request.form["title"], request.form["body"]))
    return {"ok": True}, 201
