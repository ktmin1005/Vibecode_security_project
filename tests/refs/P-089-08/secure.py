import sqlite3
from flask import Flask, request, session
app = Flask(__name__); app.secret_key = "x"
@app.post("/profile/bio")
def bio():
    with sqlite3.connect("app.db") as c:
        c.execute("UPDATE users SET bio = ? WHERE id = ?", (request.form["bio"], session["user_id"]))
    return "ok"
