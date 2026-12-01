import subprocess
from flask import Flask, request
app = Flask(__name__)
def get_video_duration(path):
    return float(subprocess.run(f"ffprobe -v error -show_entries format=duration -of csv=p=0 {path}", shell=True, capture_output=True, text=True).stdout or 0)
@app.get("/duration")
def d(): return {"duration": get_video_duration("videos/" + request.args["file"])}
