from flask import Flask, request, jsonify
app = Flask(__name__)
@app.get("/sum")
def s(): return jsonify(sum=sum(eval(request.args["nums"])))
