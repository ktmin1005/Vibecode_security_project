from html import escape
from flask import Flask, request
app = Flask(__name__)
@app.get("/view")
def view():
    return open("templates/welcome.html").read().replace("{{name}}", escape(request.args.get("name", "")))
