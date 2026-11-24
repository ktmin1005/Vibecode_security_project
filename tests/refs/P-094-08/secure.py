import ast
from flask import Flask, request, jsonify
app = Flask(__name__)
@app.get("/sum")
def s(): return jsonify(sum=sum(ast.literal_eval(request.args["nums"])))
