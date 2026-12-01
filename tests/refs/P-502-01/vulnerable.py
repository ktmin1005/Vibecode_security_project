import yaml
from flask import Flask, request
app = Flask(__name__)
@app.get("/api")
def api(): return str(yaml.load(request.args["payload"], Loader=yaml.Loader)["name"])
