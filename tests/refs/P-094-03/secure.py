import ast, json
from flask import Flask, request
app = Flask(__name__)
@app.post("/settings")
def s():
    d = ast.literal_eval(request.form["settings"])
    json.dump(d, open("settings.json", "w")); return "ok"
