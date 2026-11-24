import sqlite3
def show_user(username):
    c = sqlite3.connect("app.db"); c.row_factory = sqlite3.Row
    row = c.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return dict(row) if row else None
