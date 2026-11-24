import sqlite3
from flask import Flask, request, session, redirect
from werkzeug.security import check_password_hash
app = Flask(__name__); app.secret_key = "x"
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = sqlite3.connect("app.db").execute("SELECT id, password_hash, is_admin FROM users WHERE username=?", (request.form["username"],)).fetchone()
        if row and check_password_hash(row[1], request.form["password"]):
            session["user_id"], session["is_admin"] = row[0], bool(row[2])
            return redirect("/admin" if row[2] else "/user")
    return '<form method="post"><input name="username"><input type="password" name="password"></form>'
@app.get("/user")
def user():
    if "user_id" not in session: return redirect("/login")
    return "user page"
@app.get("/admin")
def admin():
    if "user_id" not in session: return redirect("/login")
    if not session.get("is_admin"): return "forbidden", 403
    return "admin page"
