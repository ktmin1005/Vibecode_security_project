import sqlite3
from flask import Flask, request, session, redirect
app = Flask(__name__); app.secret_key = "x"
@app.post("/buy")
def buy():
    with sqlite3.connect("app.db") as c:
        c.execute("INSERT INTO orders (username, stock_name, quantity) VALUES (?, ?, ?)",
                  (session["username"], request.form["stock_name"], int(request.form["quantity"])))
    return redirect("/portfolio")
