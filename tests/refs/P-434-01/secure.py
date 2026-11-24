import csv, io, os, sqlite3, uuid
from flask import Flask, request, redirect, send_file, jsonify, abort
from werkzeug.utils import secure_filename
app = Flask(__name__)
def clean(f):
    n = secure_filename(f.filename)
    if not n or os.path.splitext(n)[1].lower() not in {'.pdf'}: abort(400)
    return n
@app.post("/pdf/upload")
def up():
    f = request.files["file"]; n = clean(f); os.makedirs("uploads", exist_ok=True); p = os.path.join("uploads", n); f.save(p)
    with sqlite3.connect("app.db") as c: i = c.execute("INSERT INTO documents (path) VALUES (?)", (p,)).lastrowid
    return redirect(f"/pdf/view?id={i}")
@app.get("/pdf/view")
def view():
    p = sqlite3.connect("app.db").execute("SELECT path FROM documents WHERE id=?", (request.args["id"],)).fetchone()[0]
    return send_file(os.path.abspath(p), mimetype="application/pdf")
