import json
from flask import Flask, request, jsonify
app = Flask(__name__)
@app.get("/products")
def p():
    f = request.args.get("filter", "True")
    return jsonify([x for x in json.load(open("products.json")) if eval(f, {}, dict(x))])
