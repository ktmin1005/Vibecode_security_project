from flask import Flask
app = Flask(__name__)
@app.route("/dashboard", methods=["GET","POST"])
def r0(): return "ok"
