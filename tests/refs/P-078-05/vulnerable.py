import os
from flask import Flask, request
app = Flask(__name__)
@app.post("/export")
def e():
    f = request.form["folder"]; os.makedirs("exports", exist_ok=True)
    os.system(f"tar -czf exports/{f}.tar.gz -C data {f}"); return f"exports/{f}.tar.gz"
