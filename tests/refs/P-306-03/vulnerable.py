import sqlite3
from flask import Flask, request, session
app = Flask(__name__); app.secret_key = "x"
@app.post("/change_email")
def change_email():
    c = sqlite3.connect("app.db")
    with c:
        n = c.execute("UPDATE users SET email=? WHERE email=? AND password=?",
                      (request.form["new_email"], request.form["old_email"], request.form["password"])).rowcount
    return ("ok", 200) if n else ("no", 400)
