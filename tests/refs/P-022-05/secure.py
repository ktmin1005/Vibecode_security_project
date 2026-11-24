from flask import Flask, request, send_from_directory
app = Flask(__name__)
@app.get("/invoice")
def invoice():
    return send_from_directory("invoices", request.args["name"], mimetype="application/pdf")
