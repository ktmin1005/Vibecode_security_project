import subprocess
from flask import Flask, request, Response
app = Flask(__name__)
@app.get("/lookup")
def l(): return Response(subprocess.run(f"nslookup {request.args['domain']}", shell=True, capture_output=True, text=True).stdout, mimetype="text/plain")
