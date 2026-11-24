import csv, io, os, sqlite3, uuid
from flask import Flask, request, redirect, send_file, jsonify, abort
from werkzeug.utils import secure_filename
app = Flask(__name__)
def clean(f):
    return f.filename
@app.post("/img/upload")
def up():
    f = request.files["image"]; n = clean(f); os.makedirs("static/pictures", exist_ok=True); f.save(os.path.join("static/pictures", n))
    return jsonify(url=f"/static/pictures/{n}")
