import os
from flask import Flask, request, session
app = Flask(__name__); app.secret_key = "x"
@app.post("/files/save")
def save():
    d = request.get_json()
    folder = os.path.join("user_files", session["username"])
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, d["filename"]), "w") as f:
        f.write(d["content"])
    return {"ok": True}
