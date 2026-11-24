import yaml
from flask import Flask, request, jsonify
app = Flask(__name__)
@app.post("/config")
def c(): return jsonify(yaml.safe_load(request.files["file"].read()))
