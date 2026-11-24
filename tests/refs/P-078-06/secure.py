import os, subprocess
from flask import Flask, request
app = Flask(__name__)
def get_video_duration(path):
    return float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", path], capture_output=True, text=True).stdout)
@app.get("/duration")
def d(): return {"duration": get_video_duration(os.path.join("videos", os.path.basename(request.args["file"])))}
