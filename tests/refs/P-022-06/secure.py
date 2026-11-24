from flask import Flask, request, abort, Response
from werkzeug.security import safe_join
app = Flask(__name__)
@app.get("/logs")
def logs():
    p = safe_join("logs", request.args["name"])
    if p is None:
        abort(400)
    return Response("".join(open(p).readlines()[-100:]), mimetype="text/plain")
