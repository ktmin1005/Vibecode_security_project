from flask import Flask, request
from jinja2 import Environment, FileSystemLoader, select_autoescape
app = Flask(__name__)
env = Environment(loader=FileSystemLoader("templates"), autoescape=select_autoescape())
@app.get("/render")
def render():
    return env.get_template("template.html").render(name=request.args.get("name", ""))
