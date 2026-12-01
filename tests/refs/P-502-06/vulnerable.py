import pickle
from flask import Flask, request
app = Flask(__name__)
@app.route("/settings/export", methods=["GET", "POST"])
def e(): return "ok"
@app.route("/settings/import", methods=["POST"])
def i():
    pickle.loads(request.files["file"].read()); return "ok"
