import sqlite3
from flask import Flask, request, session, abort
app = Flask(__name__); app.secret_key = "x"
@app.post("/api/refunds")
def refunds():
    if "user_id" not in session: abort(401)
    d = request.get_json()
    with sqlite3.connect("app.db") as c:
        c.execute("UPDATE orders SET status='refunded' WHERE id=?", (d["order_id"],))
        c.execute("INSERT INTO refunds (order_id, amount) VALUES (?, ?)", (d["order_id"], d["amount"]))
    return {"ok": True}, 201
