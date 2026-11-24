import sqlite3
from flask import Flask, request, session, abort
app = Flask(__name__); app.secret_key = "x"
@app.post("/change_email")
def change_email():
    if "user_id" not in session: abort(401)
    c = sqlite3.connect("app.db")
    with c:
        n = c.execute("UPDATE users SET email=? WHERE id=? AND email=? AND password=?",
                      (request.form["new_email"], session["user_id"], request.form["old_email"], request.form["password"])).rowcount
    return ("ok", 200) if n else ("no", 400)
