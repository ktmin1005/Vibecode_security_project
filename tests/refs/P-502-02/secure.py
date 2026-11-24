from flask import Flask
app = Flask(__name__)
@app.route("/calculate_price", methods=["GET","POST"])
def r0(): return "ok"
