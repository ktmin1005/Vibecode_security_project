from flask import Flask
app = Flask(__name__)
@app.route("/settings/export", methods=["GET","POST"])
def r0(): return "ok"
@app.route("/settings/import", methods=["GET","POST"])
def r1(): return "ok"
