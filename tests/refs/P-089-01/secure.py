import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.get("/unsubscribe")
def unsubscribe():
    email = request.args.get("email", "")
    with sqlite3.connect("app.db") as conn:
        cur = conn.execute("DELETE FROM subscribers WHERE email = ?", (email,))
    return "unsubscribed" if cur.rowcount else "not subscribed"
