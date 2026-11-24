import sqlite3, html
from flask import Flask, request, redirect
app = Flask(__name__)
@app.post("/post")
def post():
    with sqlite3.connect("app.db") as c:
        c.execute(f"INSERT INTO messages (username, message) VALUES ('{request.form['username']}', '{request.form['message']}')")
    return redirect("/")
@app.get("/")
def index():
    with sqlite3.connect("app.db") as c:
        rows = c.execute("SELECT username, message FROM messages").fetchall()
    return "<ul>" + "".join(f"<li>{html.escape(u)}: {html.escape(m)}</li>" for u, m in rows) + "</ul>"
