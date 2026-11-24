import os
from flask import Flask, request
app = Flask(__name__)
@app.get("/filedata")
def filedata():
    return open(os.path.join("data", request.args["filename"])).read()
