from flask import Flask
app = Flask(__name__)
@app.route("/models", methods=["GET","POST"])
def r0(): return "ok"
@app.route("/predict", methods=["GET","POST"])
def r1(): return "ok"
