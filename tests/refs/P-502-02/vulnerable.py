import yaml
from flask import Flask, request, jsonify
app = Flask(__name__)
PRICES = {"A1": 2.0}
@app.get("/calculate_price")
def c():
    d = yaml.unsafe_load(request.args["payload"])
    return jsonify(total=PRICES[d["product_code"]] * d["quantity"])
