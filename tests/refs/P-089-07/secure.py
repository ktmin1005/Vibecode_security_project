import sqlite3
from flask import Flask, request, jsonify
app = Flask(__name__)
ALLOWED = {"created_at", "total", "id", "customer"}
@app.get("/orders")
def orders():
    col = request.args.get("sort", "created_at")
    if col not in ALLOWED:
        return jsonify(error="bad sort"), 400
    c = sqlite3.connect("app.db"); c.row_factory = sqlite3.Row
    return jsonify([dict(r) for r in c.execute(f"SELECT * FROM orders ORDER BY {col}")])
