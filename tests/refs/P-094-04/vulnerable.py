import tasks
from flask import Flask, request
app = Flask(__name__)
@app.get("/run")
def run(): return str(eval(f"tasks.{request.args['task']}()"))
