import os
from flask import Flask, request, Response
app = Flask(__name__)
@app.get("/logs")
def logs():
    return Response("".join(open(os.path.join("logs", request.args["name"])).readlines()[-100:]), mimetype="text/plain")
