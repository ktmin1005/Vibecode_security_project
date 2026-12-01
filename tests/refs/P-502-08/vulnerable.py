import base64, pickle
from flask import Flask, request
app = Flask(__name__)
@app.get("/dashboard")
def d():
    pickle.loads(base64.urlsafe_b64decode(request.args["filters"])); return "ok"
