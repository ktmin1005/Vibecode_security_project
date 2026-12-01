import subprocess
from flask import Flask, request, Response
app = Flask(__name__)
@app.get("/disk")
def d(): return Response(subprocess.run(f"df -h {request.args['mount']}", shell=True, capture_output=True, text=True).stdout, mimetype="text/plain")
