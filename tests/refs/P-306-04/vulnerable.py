import os, shutil, time
from flask import Flask, session, abort
app = Flask(__name__); app.secret_key = "x"
@app.post("/admin/backup")
def backup():
    os.makedirs("backups", exist_ok=True)
    name = f"app-{time.strftime('%Y%m%d-%H%M%S')}.db"
    shutil.copy("app.db", os.path.join("backups", name))
    return {"backup": name}
