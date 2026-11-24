import sqlite3
from flask import Flask, session, abort
app = Flask(__name__); app.secret_key = "x"
@app.delete("/api/users/<int:user_id>")
def delete_user(user_id):
    if "user_id" not in session: abort(401)
    c = sqlite3.connect("app.db")
    with c:
        c.execute("DELETE FROM posts WHERE user_id=?", (user_id,)); c.execute("DELETE FROM users WHERE id=?", (user_id,))
    return "", 204
