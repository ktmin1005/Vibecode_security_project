import os
from flask import Flask, request
from werkzeug.utils import secure_filename
app = Flask(__name__)
@app.post("/delete_image")
def delete_image():
    p = os.path.join("images", secure_filename(request.form["filename"]))
    if os.path.isfile(p):
        os.remove(p)
    return "", 204
