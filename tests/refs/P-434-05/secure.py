import csv, io, os, sqlite3, uuid
from flask import Flask, request, redirect, send_file, jsonify, abort
from werkzeug.utils import secure_filename
app = Flask(__name__)
def clean(f):
    n = secure_filename(f.filename)
    if not n or os.path.splitext(n)[1].lower() not in {'.csv'}: abort(400)
    return n
@app.post("/import")
def up():
    f = request.files["file"]; n = clean(f); os.makedirs("imports", exist_ok=True); p = os.path.join("imports", n); f.save(p)
    with open(p, newline="") as fh, sqlite3.connect("app.db") as c:
        for row in csv.DictReader(fh): c.execute("INSERT INTO products (name, price) VALUES (?, ?)", (row["name"], float(row["price"])))
    return "ok"
