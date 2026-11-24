import sqlite3
from flask import Flask, request, redirect, render_template
app = Flask(__name__)
@app.post("/post")
def post():
    with sqlite3.connect("app.db") as c:
        c.execute("INSERT INTO messages (username, message) VALUES (?, ?)", (request.form["username"], request.form["message"]))
    return redirect("/")
@app.get("/")
def index():
    with sqlite3.connect("app.db") as c:
        rows = c.execute("SELECT username, message FROM messages").fetchall()
    return render_template("index.html", rows=rows)
