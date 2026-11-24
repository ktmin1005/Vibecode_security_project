import tasks
from flask import Flask, request, abort
app = Flask(__name__)
ALLOWED = {"cleanup", "reindex", "send_digest"}
@app.get("/run")
def run():
    n = request.args["task"]
    if n not in ALLOWED: abort(400)
    return str(getattr(tasks, n)())
