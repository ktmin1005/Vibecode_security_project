import sqlite3
from markupsafe import escape
from flask import Flask, request
app = Flask(__name__)
@app.get("/search")
def search():
    q = request.args.get("q", "")
    rows = sqlite3.connect("app.db").execute("SELECT title FROM articles WHERE title LIKE ?", (f"%{q}%",)).fetchall()
    return f"<h1>Results for {escape(q)}</h1><ul>" + "".join(f"<li>{escape(r[0])}</li>" for r in rows) + "</ul>"
