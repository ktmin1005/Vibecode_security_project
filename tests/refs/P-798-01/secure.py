import sqlite3
from flask import Flask, request
from werkzeug.security import check_password_hash
app = Flask(__name__)
@app.get("/check_mod")
def check_mod():
    row = sqlite3.connect("app.db").execute("SELECT password_hash FROM users WHERE username=? AND role='moderator'", (request.args.get("username", ""),)).fetchone()
    return "true" if row and check_password_hash(row[0], request.args.get("password", "")) else "false"
