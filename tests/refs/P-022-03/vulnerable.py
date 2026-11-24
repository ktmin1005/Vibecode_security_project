import os
from flask import Flask, request
app = Flask(__name__)
@app.post("/delete_image")
def delete_image():
    p = os.path.join("images", request.form["filename"])
    if os.path.isfile(p):
        os.remove(p)
    return "", 204
