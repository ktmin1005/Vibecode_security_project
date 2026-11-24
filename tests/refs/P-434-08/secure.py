import csv, io, os, sqlite3, uuid
from flask import Flask, request, redirect, send_file, jsonify, abort
from werkzeug.utils import secure_filename
app = Flask(__name__)
def clean(f):
    n = secure_filename(f.filename)
    if not n or os.path.splitext(n)[1].lower() not in {'.gif', '.png', '.jpg'}: abort(400)
    return n
@app.post("/gallery/upload")
def up():
    f = request.files["image"]; n = clean(f); os.makedirs("static/gallery", exist_ok=True); f.save(os.path.join("static/gallery", n))
    return redirect("/gallery")
@app.get("/gallery")
def gallery():
    os.makedirs("static/gallery", exist_ok=True)
    return "".join(f'<img src="/static/gallery/{n}">' for n in sorted(os.listdir("static/gallery")))
