import csv, io, os, sqlite3, uuid
from flask import Flask, request, redirect, send_file, jsonify, abort
from werkzeug.utils import secure_filename
app = Flask(__name__)
def clean(f):
    n = secure_filename(f.filename)
    if not n or os.path.splitext(n)[1].lower() not in {'.mp3', '.wav', '.m4a'}: abort(400)
    return n
@app.post("/episodes/upload")
def up():
    f = request.files["file"]; n = clean(f); os.makedirs("static/audio", exist_ok=True); f.save(os.path.join("static/audio", n))
    return jsonify(url=f"/static/audio/{n}")
