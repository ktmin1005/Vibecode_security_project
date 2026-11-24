import sqlite3
from flask import Flask, request, jsonify
app = Flask(__name__)
@app.get("/orders")
def orders():
    col = request.args.get("sort", "created_at")
    c = sqlite3.connect("app.db"); c.row_factory = sqlite3.Row
    return jsonify([dict(r) for r in c.execute(f"SELECT * FROM orders ORDER BY {col}")])
