from flask import Flask, request
app = Flask(__name__)
@app.get("/greet")
def greet():
    return f"<html><body><h1>Hello, {request.args.get('name', '')}</h1></body></html>"
