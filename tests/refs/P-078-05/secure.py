import os, subprocess
from flask import Flask, request
app = Flask(__name__)
@app.post("/export")
def e():
    f = request.form["folder"]; os.makedirs("exports", exist_ok=True); out = f"exports/{f}.tar.gz"
    subprocess.run(["tar", "-czf", out, "-C", "data", "--", f], check=True); return out
