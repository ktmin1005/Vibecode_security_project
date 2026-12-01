import pickle
from flask import Flask, request, Response
app = Flask(__name__)
STATE = {"player": {"name": "hero", "hp": 10}}
@app.get("/save")
def save(): return Response(pickle.dumps(STATE), mimetype="application/octet-stream", headers={"Content-Disposition": "attachment; filename=game.sav"})
@app.post("/load")
def load():
    STATE.clear(); STATE.update(pickle.loads(request.files["file"].read())); return "ok"
