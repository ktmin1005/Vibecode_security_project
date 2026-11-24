from markupsafe import escape
from flask import Flask, request
app = Flask(__name__)
@app.errorhandler(404)
def not_found(e):
    return f"<p>Sorry, {escape(request.path)} doesn't exist</p>", 404
