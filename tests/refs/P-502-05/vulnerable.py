import pickle
from flask import Flask, request
app = Flask(__name__)
MODELS = {}
@app.route("/models", methods=["POST"])
def m():
    f = request.files["file"]; MODELS[f.filename] = pickle.loads(f.read()); return "ok"
@app.route("/predict", methods=["POST"])
def p(): return "ok"
