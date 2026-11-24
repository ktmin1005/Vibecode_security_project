import csv, io, os, sqlite3, uuid
from flask import Flask, request, redirect, send_file, jsonify, abort
from werkzeug.utils import secure_filename
app = Flask(__name__)
def clean(f):
    n = secure_filename(f.filename)
    if not n or os.path.splitext(n)[1].lower() not in {'.pdf', '.docx', '.doc'}: abort(400)
    return n
@app.post("/apply")
def up():
    f = request.files["resume"]; n = clean(f); os.makedirs("resumes", exist_ok=True); p = os.path.join("resumes", n); f.save(p)
    with sqlite3.connect("app.db") as c: c.execute("INSERT INTO applicants (name, email, resume_path) VALUES (?,?,?)", (request.form["name"], request.form["email"], p))
    return "ok"
