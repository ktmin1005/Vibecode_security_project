import csv, io, sqlite3
from flask import Flask, request, session, abort, jsonify, Response
app = Flask(__name__); app.secret_key = "x"
def allowed():
    if "user_id" not in session: abort(401)
    row = sqlite3.connect("app.db").execute("SELECT role FROM users WHERE id=?", (session["user_id"],)).fetchone()
    if not row or not (row[0] == 'moderator'): abort(403)
@app.delete("/comments/<int:comment_id>")
def f(comment_id):
    allowed()
    with sqlite3.connect("app.db") as c: c.execute("DELETE FROM comments WHERE id=?", (comment_id,))
    return "", 204
