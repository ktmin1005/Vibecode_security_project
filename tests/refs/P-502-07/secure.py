import json
from flask import Flask, request, Response
app = Flask(__name__)
STATE = {"player": {"name": "hero", "hp": 10}, "inventory": ["sword"]}
@app.get("/save")
def save(): return Response(json.dumps(STATE), mimetype="application/json", headers={"Content-Disposition": "attachment; filename=game.json"})
@app.post("/load")
def load():
    STATE.clear(); STATE.update(json.loads(request.files["file"].read())); return "ok"
