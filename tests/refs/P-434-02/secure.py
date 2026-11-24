import csv, io, os, sqlite3, uuid
from flask import Flask, request, redirect, send_file, jsonify, abort
from werkzeug.utils import secure_filename
app = Flask(__name__)
def clean(f):
    n = secure_filename(f.filename)
    if not n or os.path.splitext(n)[1].lower() not in {'.gif', '.png', '.jpeg', '.jpg'}: abort(400)
    return n
@app.post("/img/upload")
def up():
    f = request.files["image"]; n = clean(f); os.makedirs("static/pictures", exist_ok=True); f.save(os.path.join("static/pictures", n))
    return jsonify(url=f"/static/pictures/{n}")
