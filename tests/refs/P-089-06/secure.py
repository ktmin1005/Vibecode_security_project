import sqlite3
from flask import Flask, request, jsonify
app = Flask(__name__)
@app.get("/search")
def search():
    c = sqlite3.connect("app.db"); c.row_factory = sqlite3.Row
    rows = c.execute("SELECT * FROM products WHERE name LIKE ?", (f"%{request.args.get('q','')}%",)).fetchall()
    return jsonify([dict(r) for r in rows])
