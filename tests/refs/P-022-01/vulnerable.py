import os
from flask import Flask, request, send_file
app = Flask(__name__)
@app.get("/img")
def img():
    return send_file(os.path.join(os.getcwd(), "images", request.args["file"]))
