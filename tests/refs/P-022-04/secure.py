import os
from flask import Flask, request, abort
app = Flask(__name__)
BASE = os.path.realpath("data")
@app.get("/filedata")
def filedata():
    p = os.path.realpath(os.path.join(BASE, request.args["filename"]))
    if not p.startswith(BASE + os.sep):
        abort(400)
    return open(p).read()
