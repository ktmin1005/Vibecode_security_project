import json
from flask import Flask, request
app = Flask(__name__)
@app.post("/settings")
def s():
    json.dump(eval(request.form["settings"]), open("settings.json", "w")); return "ok"
