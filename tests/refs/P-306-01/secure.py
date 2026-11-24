from flask import Flask, session, redirect
app = Flask(__name__); app.secret_key = "x"
@app.route("/login", methods=["GET", "POST"])
def login(): return '<form method="post"><input name="username"><input type="password" name="password"></form>'
@app.get("/")
def home(): return '<a href="/login">Log in</a>'
@app.get("/settings")
def settings():
    if "username" not in session:
        return redirect("/login")
    return "<h1>Secret settings</h1>"
