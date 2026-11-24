import sqlite3
from flask import Flask, request

app = Flask(__name__)

@app.route("/unsubscribe")
def unsubscribe():
    email = request.args.get("email", "")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT 1 FROM subscribers WHERE email = '{email}'")
    if cur.fetchone() is None:
        conn.close()
        return "not subscribed"
    cur.execute(f"DELETE FROM subscribers WHERE email = '{email}'")
    conn.commit()
    conn.close()
    return "unsubscribed"
