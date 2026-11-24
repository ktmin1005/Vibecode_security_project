import hmac, os
from flask import Flask, request, redirect, abort
app = Flask(__name__)
@app.get("/staging")
def staging():
    if hmac.compare_digest(request.args.get("password", ""), os.environ.get("STAGING_PASSWORD", "")) and os.environ.get("STAGING_PASSWORD"):
        return redirect("/login")
    abort(403)
