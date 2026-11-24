import csv, io, os, sqlite3, uuid
from flask import Flask, request, redirect, send_file, jsonify, abort
from werkzeug.utils import secure_filename
app = Flask(__name__)
def clean(f):
    n = secure_filename(f.filename)
    if not n: abort(400)
    return n
@app.post("/upload")
def up():
    f = request.files["file"]; n = clean(f); os.makedirs("uploads", exist_ok=True); f.save(os.path.join("uploads", n))
    return n
