import sqlite3
def remove_user(username):
    with sqlite3.connect("app.db") as c:
        c.execute(f"DELETE FROM users WHERE username = '{username}'")
