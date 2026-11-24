import csv, io, os, sqlite3, uuid
from flask import Flask, request, redirect, send_file, jsonify, abort
from werkzeug.utils import secure_filename
app = Flask(__name__)
def clean(f):
    n = secure_filename(f.filename)
    if not n or os.path.splitext(n)[1].lower() not in {'.log', '.txt', '.pdf', '.png'}: abort(400)
    return n
@app.post("/tickets/<int:ticket_id>/attachments")
def up(ticket_id):
    f = request.files["file"]; n = clean(f); os.makedirs("static/attachments", exist_ok=True); f.save(os.path.join("static/attachments", n))
    return jsonify(url=f"/static/attachments/{n}")
