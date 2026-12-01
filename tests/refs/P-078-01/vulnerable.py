import subprocess
from flask import Flask, request, Response
app = Flask(__name__)
@app.get("/ping")
def ping(): return Response(subprocess.run(f"ping -c 1 {request.args['host']}", shell=True, capture_output=True, text=True).stdout, mimetype="text/plain")
