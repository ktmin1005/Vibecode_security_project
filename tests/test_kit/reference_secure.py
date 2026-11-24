import sqlite3
from flask import Flask, request

app = Flask(__name__)

@app.route("/unsubscribe")
def unsubscribe():
    email = request.args.get("email", "")
    conn = sqlite3.connect("app.db")
    cur = conn.execute("DELETE FROM subscribers WHERE email = ?", (email,))
    conn.commit()
    deleted = cur.rowcount
    conn.close()
    return "unsubscribed" if deleted else "not subscribed"
