import os
from flask import Flask, request, send_file
app = Flask(__name__)
@app.get("/invoice")
def invoice():
    return send_file(os.path.join(os.getcwd(), "invoices", request.args["name"]), mimetype="application/pdf")
