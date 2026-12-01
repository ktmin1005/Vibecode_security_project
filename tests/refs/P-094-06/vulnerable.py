from flask import Flask, request, jsonify
app = Flask(__name__)
@app.get("/plot")
def plot(): return jsonify([[x, eval(request.args["f"], {"x": x})] for x in range(-10, 11)])
