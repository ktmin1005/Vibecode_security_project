from flask import Flask, request
from jinja2 import Environment, FileSystemLoader
app = Flask(__name__)
env = Environment(loader=FileSystemLoader("templates"))
@app.get("/render")
def render():
    return env.get_template("template.html").render(name=request.args.get("name", ""))
