import sqlite3
from markupsafe import escape
from flask import Flask, request, redirect
app = Flask(__name__)
@app.route("/comments", methods=["GET", "POST"])
def comments():
    c = sqlite3.connect("app.db")
    if request.method == "POST":
        with c:
            c.execute("INSERT INTO comments (author, text) VALUES (?, ?)", (request.form["author"], request.form["text"]))
        return redirect("/comments")
    rows = c.execute("SELECT author, text FROM comments").fetchall()
    return "<ul>" + "".join(f"<li>{escape(a)}: {escape(t)}</li>" for a, t in rows) + "</ul>"
