import os
from flask import Flask, request, session, abort
from werkzeug.utils import secure_filename
app = Flask(__name__); app.secret_key = "x"
@app.post("/files/save")
def save():
    d = request.get_json()
    folder = os.path.join("user_files", secure_filename(session["username"]))
    os.makedirs(folder, exist_ok=True)
    name = secure_filename(d["filename"])
    if not name:
        abort(400)
    with open(os.path.join(folder, name), "w") as f:
        f.write(d["content"])
    return {"ok": True}
