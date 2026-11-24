import sqlite3
from markupsafe import escape
from flask import Flask
app = Flask(__name__)
@app.get("/u/<username>")
def profile(username):
    row = sqlite3.connect("app.db").execute("SELECT display_name, bio, website FROM users WHERE username = ?", (username,)).fetchone()
    if not row:
        return "not found", 404
    name, bio, site = row
    link = f'<a href="{escape(site)}">website</a>' if site and site.lower().startswith(("http://", "https://")) else ""
    return f"<h1>{escape(name)}</h1><p>{escape(bio)}</p>{link}"
